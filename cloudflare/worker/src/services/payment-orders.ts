import type { D1Database } from "../types/d1.ts";
import { firstRow, runStatement } from "../repositories/d1.ts";
import { D1PaymentOrderRepository, type PaymentOrderRecord, type PaymentAuditLogRecord } from "../repositories/payment-orders.ts";
import { fulfillPaymentOrder } from "./payment-fulfillment.ts";

export class PaymentOrderError extends Error {
    status: number;
    code: string;
    constructor(status: number, message: string, code: string) {
        super(message);
        this.name = "PaymentOrderError";
        this.status = status;
        this.code = code;
    }
}

function errNotFound(): PaymentOrderError {
    return new PaymentOrderError(404, "Payment order not found", "ORDER_NOT_FOUND");
}

function errBadRequest(msg: string): PaymentOrderError {
    return new PaymentOrderError(400, msg, "BAD_REQUEST");
}

const REFUNDABLE_STATUSES = new Set([
    "PAID",
    "COMPLETED",
    "REFUND_REQUESTED",
    "PARTIALLY_REFUNDED",
]);

export interface AdminRefundResult {
    success: boolean;
    warning?: string;
    require_force?: boolean;
    balance_deducted?: number;
    subscription_days_deducted?: number;
}

export class D1PaymentOrderService {
    private db: D1Database;
    private repo: D1PaymentOrderRepository;
    constructor(db: D1Database) {
        this.db = db;
        this.repo = new D1PaymentOrderRepository(db);
    }

    async list(params: {
        page: number; pageSize: number;
        userId?: number; status?: string; orderType?: string;
        paymentType?: string; keyword?: string;
    }): Promise<{ items: PaymentOrderRecord[]; total: number }> {
        return this.repo.list(params);
    }

    async getById(id: number): Promise<{ order: PaymentOrderRecord; auditLogs: PaymentAuditLogRecord[] }> {
        const order = await this.repo.getById(id);
        if (!order) throw errNotFound();
        const auditLogs = await this.repo.getAuditLogs(String(id));
        return { order, auditLogs };
    }

    async cancelOrder(id: number): Promise<string> {
        const order = await this.repo.getById(id);
        if (!order) throw errNotFound();
        if (order.status !== "PENDING") throw errBadRequest("Only pending orders can be cancelled");
        await this.repo.updateStatus(id, "CANCELLED", { failed_reason: "Cancelled by admin" });
        return "Order cancelled successfully";
    }

    async retryFulfillment(id: number): Promise<void> {
        const order = await this.repo.getById(id);
        if (!order) throw errNotFound();
        if (order.status !== "PAID" && !(order.status === "FAILED" && order.paidAt !== null)) {
            throw errBadRequest("Only paid orders can be retried");
        }
        await fulfillPaymentOrder(this.db, this.repo, order, new Date().toISOString(), "admin");
    }

    async refundOrder(
        id: number,
        input: { amount?: number; reason?: string; deductBalance?: boolean; force?: boolean }
    ): Promise<AdminRefundResult> {
        const order = await this.repo.getById(id);
        if (!order) throw errNotFound();
        if (!REFUNDABLE_STATUSES.has(order.status)) {
            throw errBadRequest(`Orders in status ${order.status} cannot be refunded`);
        }

        const remaining = Number((order.amount - (order.refundAmount || 0)).toFixed(6));
        if (remaining <= 0) {
            throw errBadRequest("Order has already been fully refunded");
        }

        const amount = input.amount !== undefined ? Number(input.amount) : remaining;
        if (!Number.isFinite(amount) || amount <= 0 || amount > remaining + 1e-6) {
            throw errBadRequest("Refund amount must be positive and cannot exceed remaining refundable amount");
        }

        const now = new Date().toISOString();
        let balanceDeducted = 0;

        if (order.orderType === "balance" && input.deductBalance !== false) {
            const userRow = await firstRow<{ balance: number }>(
                this.db,
                "SELECT balance FROM users WHERE id = ?",
                [order.userId]
            );
            const currentBalance = Number(userRow?.balance ?? 0);
            if (currentBalance < amount && !input.force) {
                return {
                    success: false,
                    require_force: true,
                    warning: "Insufficient user balance",
                };
            }
            balanceDeducted = Math.min(currentBalance, amount);
            if (balanceDeducted > 0) {
                await runStatement(
                    this.db,
                    "UPDATE users SET balance = MAX(0, balance - ?), updated_at = ? WHERE id = ?",
                    [balanceDeducted, now, order.userId]
                );
            }
        }

        const newTotalRefund = Number(((order.refundAmount || 0) + amount).toFixed(6));
        const nextStatus = newTotalRefund + 1e-6 >= order.amount ? "REFUNDED" : "PARTIALLY_REFUNDED";

        await this.repo.updateStatus(id, nextStatus, {
            refund_amount: newTotalRefund,
            refund_reason: input.reason ?? order.refundReason ?? "",
            refund_at: now,
            force_refund: input.force ? 1 : 0,
        });
        await this.repo.writeAuditLog(
            String(id),
            "ORDER_REFUNDED",
            `Refunded ${amount}${input.reason ? `: ${input.reason}` : ""}`,
            "admin"
        );

        return {
            success: true,
            balance_deducted: balanceDeducted,
        };
    }

    async queryRefund(id: number): Promise<AdminRefundResult> {
        const order = await this.repo.getById(id);
        if (!order) throw errNotFound();
        if (order.status === "REFUND_PENDING" || order.status === "REFUNDING") {
            const now = new Date().toISOString();
            await this.repo.updateStatus(id, "REFUNDED", { refund_at: now });
            await this.repo.writeAuditLog(String(id), "REFUND_FINALIZED", "Refund confirmed via query", "admin");
        }
        return { success: true };
    }
}

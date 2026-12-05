import type { D1Database } from "../types/d1.ts";
import { firstRow, runStatement } from "../repositories/d1.ts";
import type { D1PaymentOrderRepository, PaymentOrderRecord } from "../repositories/payment-orders.ts";

function addDaysISO(baseIso: string, days: number): string {
    const ms = Date.parse(baseIso);
    const startMs = Number.isFinite(ms) ? ms : Date.now();
    return new Date(startMs + days * 86_400_000).toISOString();
}

export async function fulfillPaymentOrder(
    db: D1Database,
    orders: D1PaymentOrderRepository,
    order: PaymentOrderRecord,
    timestamp: string,
    operator: string
): Promise<boolean> {
    if (order.orderType === "balance") {
        await runStatement(
            db,
            "UPDATE users SET balance = balance + ?, updated_at = ? WHERE id = ?",
            [order.amount, timestamp, order.userId]
        );
        await orders.updateStatus(order.id, "COMPLETED", { completed_at: timestamp });
        await orders.writeAuditLog(
            String(order.id),
            "ORDER_FULFILLED",
            `Balance credited: ${order.amount}`,
            operator
        );
        return true;
    }

    if (order.orderType === "subscription") {
        let groupId = order.subscriptionGroupId;
        let validityDays = order.subscriptionDays;

        if ((!groupId || !validityDays) && order.planId) {
            const plan = await firstRow<{ group_id: number; validity_days: number }>(
                db,
                "SELECT group_id, validity_days FROM subscription_plans WHERE id = ?",
                [order.planId]
            );
            if (plan) {
                if (!groupId) groupId = plan.group_id;
                if (!validityDays) validityDays = plan.validity_days;
            }
        }

        if (!groupId || !validityDays || validityDays <= 0) {
            await orders.writeAuditLog(
                String(order.id),
                "ORDER_PAID",
                "Payment verified; subscription fulfillment requires plan mapping",
                operator
            );
            return false;
        }

        const existing = await firstRow<{ id: number; expires_at: string }>(
            db,
            `SELECT id, expires_at FROM user_subscriptions
             WHERE user_id = ? AND group_id = ? AND status = 'active' AND deleted_at IS NULL
             ORDER BY expires_at DESC LIMIT 1`,
            [order.userId, groupId]
        );

        if (existing && existing.expires_at > timestamp) {
            const nextExpires = addDaysISO(existing.expires_at, validityDays);
            await runStatement(
                db,
                "UPDATE user_subscriptions SET expires_at = ?, updated_at = ? WHERE id = ?",
                [nextExpires, timestamp, existing.id]
            );
        } else {
            const nextExpires = addDaysISO(timestamp, validityDays);
            await runStatement(
                db,
                `INSERT INTO user_subscriptions (
                    created_at, updated_at, starts_at, expires_at, status,
                    daily_window_start, weekly_window_start, monthly_window_start,
                    daily_usage_usd, weekly_usage_usd, monthly_usage_usd,
                    assigned_at, notes, group_id, user_id, assigned_by
                ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, 0, 0, 0, ?, ?, ?, ?, NULL)`,
                [
                    timestamp,
                    timestamp,
                    timestamp,
                    nextExpires,
                    timestamp,
                    timestamp,
                    timestamp,
                    timestamp,
                    `Payment order ${order.outTradeNo}`,
                    groupId,
                    order.userId,
                ]
            );
        }

        await orders.updateStatus(order.id, "COMPLETED", { completed_at: timestamp });
        await orders.writeAuditLog(
            String(order.id),
            "ORDER_FULFILLED",
            `Subscription granted/extended: group ${groupId}, ${validityDays} days`,
            operator
        );
        return true;
    }

    await orders.writeAuditLog(
        String(order.id),
        "ORDER_PAID",
        `Payment verified for unsupported order_type: ${order.orderType}`,
        operator
    );
    return false;
}

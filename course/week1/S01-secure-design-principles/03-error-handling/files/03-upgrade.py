# POST /api/billing/upgrade   {"plan": "pro"}
# Moves the signed-in customer to a paid plan.
PRICES = {"pro": 900, "business": 2900}   # US cents per month


@app.post("/api/billing/upgrade")
@login_required
def upgrade():
    plan = (request.get_json(silent=True) or {}).get("plan")
    if plan not in PRICES:
        return {"error": "Unknown plan"}, 400

    try:
        payments.charge(current_user.customer_id, PRICES[plan])
    except PaymentError as e:
        app.logger.debug("charge failed for user %s: %s", current_user.id, e)

    current_user.plan = plan
    db.session.commit()
    return {"status": "upgraded", "plan": plan}

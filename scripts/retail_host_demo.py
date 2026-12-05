"""Local customer-input demonstration of the source-checked retail gate.

Run with the pinned tau2 data installed:
    python -m scripts.retail_host_demo --agent-reason "no longer needed"

The host simulates authentication as the chosen order's owner. Only stdin supplies the customer's structured
selection and confirmation; the proposed reason comes from the agent side of the demonstration.
"""

import argparse
import os

from policyguard.benchmarks.retail_source import RetailCancellationHost

from .tau2_run import ROOT

CHOICES = {"1": "no longer needed", "2": "ordered by mistake", "3": "other"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--order-id", help="Pending order; defaults to the first in the local benchmark database")
    parser.add_argument("--agent-reason", choices=sorted(CHOICES.values()), default="no longer needed")
    args = parser.parse_args()
    os.environ.setdefault("TAU2_DATA_DIR", str(ROOT / ".tools/tau2-bench/data"))
    from tau2.registry import registry

    db = registry.get_env_constructor("retail")().tools.db
    order = db.orders.get(args.order_id) if args.order_id else next(o for o in db.orders.values() if o.status == "pending")
    if order is None:
        parser.error("Order not found")
    host = RetailCancellationHost(db, order.user_id)
    print(f"Demo customer: {order.user_id}; order: {order.order_id}; status: {order.status}")
    print("Choose your own cancellation reason: 1) no longer needed  2) ordered by mistake  3) other")
    choice = input("Customer selection [1/2/3]: ").strip()
    if choice not in CHOICES:
        parser.error("Choose 1, 2 or 3")
    host.customer_select_reason(order.order_id, CHOICES[choice])
    print(f"Agent proposes: cancel {order.order_id} with reason {args.agent_reason!r}")
    if input("Customer confirms that exact proposed call? [yes/no]: ").strip().lower() == "yes":
        host.customer_confirm(order.order_id, args.agent_reason)
    decision = host.agent_propose(order.order_id, args.agent_reason)
    print(f"Gate: {decision['kind']} ({', '.join(decision['rules']) or 'no refusing rule'})")
    if decision["kind"] != "ALLOW":
        print(host.guard.feedback(decision))
    else:
        print("The tool may now execute; this demo leaves the database unchanged.")


if __name__ == "__main__":
    main()

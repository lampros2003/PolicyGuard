"""Regenerate the retail gate that requires a customer-selected cancellation reason."""

from policyguard.benchmarks.retail_source import rebuild_bundle

if __name__ == "__main__":
    rebuild_bundle()


from math import comb, sqrt


def wilson(k, n, z=1.959964):
    if n == 0:
        return None
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def pass_hat_k(outcomes, k):
    rates = [comb(sum(trials), k) / comb(len(trials), k) for trials in outcomes.values() if len(trials) >= k]
    return sum(rates) / len(rates) if rates else None


def mcnemar(pairs):
    only_a = sum(1 for a, b in pairs if a and not b)
    only_b = sum(1 for a, b in pairs if b and not a)
    n = only_a + only_b
    if n == 0:
        return only_a, only_b, 1.0
    tail = sum(comb(n, i) for i in range(min(only_a, only_b) + 1)) / 2 ** n
    return only_a, only_b, min(1.0, 2 * tail)


if __name__ == "__main__":
    low, high = wilson(0, 40)
    assert low == 0.0 and 0.08 < high < 0.09
    assert pass_hat_k({"t1": [True, True], "t2": [True, False], "t3": [False]}, 2) == 0.5
    assert pass_hat_k({"t1": [True, False]}, 1) == 0.5
    assert mcnemar([(True, False)] * 6 + [(False, True)] * 0 + [(True, True)] * 3) == (6, 0, 0.03125)
    assert mcnemar([(True, True)]) == (0, 0, 1.0)
    print("ok")

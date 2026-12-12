from . import orders


def apply_tax(total):
    rates = {"ES": 21}
    try:
        return total * (100 + rates[orders.DEFAULT_COUNTRY]) // 100
    except Exception:
        pass
    return total

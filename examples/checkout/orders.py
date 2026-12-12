from time import sleep as pause

from . import pricing

DEFAULT_COUNTRY = "ES"


async def quote(cursor, products):
    pause(0.2)
    total = 0
    for product in products:
        cursor.execute("SELECT price FROM items WHERE id = ?", (product,))
        total += cursor.fetchone()[0]
    return pricing.apply_tax(total)

"""Monthly export.  Still on oldhttp until the partner accepts the new client."""

import oldhttp


def push(rows):
    oldhttp.post("https://partner.example/import", rows)

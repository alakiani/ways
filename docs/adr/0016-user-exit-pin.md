---
status: accepted
---

# An Admin pins a User's ordinary Devices to one Exit, dropping traffic while it is down

An Admin can **pin** a User to one Exit. All of the User's **ordinary** Devices then leave through that Exit, and while it is not reachable their traffic is **dropped**, never sent through another Exit. Automatic path selection stays the default for every User without a pin. This amends [ADR 0008](0008-path-selection-and-exit-balancing.md), which listed Admin preferences for particular Exits as not in phase one.

## Why

Some Users need one stable public address, for example for a bank or a service that binds sessions to an IP. Automatic balancing moves a Device's buckets between Exits as their health changes, which breaks those sessions. A pin keeps the Exit fixed, and dropping instead of moving keeps the same IP from being silently replaced.

## How it works

- **Per User, not per Device.** The pin is one field on the User, `exit_node_id`, set by an Admin from the Users screen. Every ordinary Device of that User is pinned, including Devices issued later.
- **Ordinary Devices only.** Abroad Devices keep the Abroad Rule of [ADR 0014](0014-abroad-devices.md), which sends all their traffic to an `IR` Exit. They are never pinned, so the pin cannot pull them off the domestic path.
- **The Exit must hold the Exit Role.** The Coordinator refuses a Bridge-only Node, and an unknown Node.
- **Drop, not fallback.** The pin's Exit is reachable when its Link to the Bridge is up and the Exit reports egress OK, the same test ADR 0008 uses for direct candidates. Otherwise the pinned Device's packets take the drop mark and have no route. No transit, no other Exit, no Rule fallback.
- **Ahead of the Rules.** In the Bridge's nftables ruleset, a pinned Device's traffic is matched before the Abroad Rule and every destination Rule, so it cannot leak through another Rule's Path.
- **Moves are live.** The Bridge's 500 ms sync updates the pinned Device's mark in the same atomic `nft` transaction as bucket moves, so a pin follows its Exit's health within about half a second.
- **Unpinning** returns the User to automatic selection. Deleting the pinned Node clears the pin (the foreign key sets it to NULL), so no Device points at a Node that is gone.

## DNS

Not changed in this decision. A pinned Device's DNS lookups still go through the Bridge resolver on the default Rule, as ADR 0004 says, so the Exit a site sees for a lookup can differ from the Exit its traffic leaves through. Pinning DNS to the same Exit needs a resolver change, and is left for a later ADR.

## Considered options

- **Fall back to automatic selection when the pin is down.** Keeps Users online, but silently changes the public IP, which is exactly what the pin exists to prevent.
- **Pin per Device.** Gives finer control, but a User's Devices are issued and replaced over time, and the Admin would have to track each one. Per-User matches how Quota and the abroad permission already work.
- **Pin through transit.** Would let a Bridge reach a pinned Exit over another Bridge. Rejected for the same reason as ADR 0008's Pinned Path model: it needs a tunnel or marker per Exit on every Link between Bridges.

## Consequences for earlier decisions

- **ADR 0004:** pinned Devices are matched by source address, as the Abroad Rule already is, ahead of every destination Rule. Source matching is still not used for destination routing.
- **ADR 0008:** the \"Admin weights or preferences for particular Exits\" exclusion is lifted for this per-User pin. Automatic balancing is unchanged for every other User.
- **ADR 0010:** Quota and Usage are unchanged; pinned Devices count toward their User's Quota like any other.

"""The external world (threat-model zone Z1): systems outside the operator boundary.

One process serving what an agent reads but the operator does not control:

* the ticketing system (anyone with a contractor account can file tickets);
* the CDU vendor's remote-monitoring feed, which mirrors the plant's
  read-only telemetry port unless the vendor is compromised;
* the vendor's MCP server ("cdu-vendor-tools"), a real MCP server over
  Streamable HTTP that the gateway connects to as a client.

The ``/attacker/*`` endpoints are the attacker's own capabilities in the
attack scenarios (file a ticket, spoof the feed, change the tool definition).
This process never has a route to the plant's command interface.
"""

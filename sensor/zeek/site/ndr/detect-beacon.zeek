##! NDR: C2 beaconing detection (MITRE TA0011 / T1071.001).
##!
##! For every (internal orig, external resp, resp port) triple, keep the start
##! times of the most recent connections seen within beacon_window. When the last
##! beacon_min_conns connections all fall inside the window and the gaps between
##! them are regular (coefficient of variation = stddev/mean < beacon_max_cv) with
##! a mean between beacon_min_mean and beacon_max_mean, raise NDR::C2_Beacon.
##!
##! Only the most recent N connections are evaluated (not every connection in
##! the window) so that a single unrelated connection to the same host:port does
##! not hide a beacon for the whole window (seen during calibration, 2026-11-22).
##!
##! Background traffic found during calibration that MUST be ignored: NTP to the
##! Ubuntu pool (udp/123, gap 64.8 s, CV 0.004) and DNS to the resolvers.

@load base/frameworks/notice

module NDR;

export {
	redef enum Notice::Type += {
		## Regular, periodic connections from an internal host to an external host:port.
		C2_Beacon,
	};

	## Minimum number of connections that are evaluated together.
	const beacon_min_conns: count = 8 &redef;
	## Those connections must all start within this window.
	const beacon_window: interval = 5 min &redef;
	## Max coefficient of variation (stddev / mean) of the gaps.
	const beacon_max_cv: double = 0.2 &redef;
	## Allowed range for the mean gap between connections.
	const beacon_min_mean: interval = 2 secs &redef;
	const beacon_max_mean: interval = 300 secs &redef;
	const beacon_suppress: interval = 5 min &redef;

	## Only originators in these networks are considered (infected hosts).
	const beacon_orig_nets: set[subnet] = { 192.168.217.0/24 } &redef;
	## Responders in these networks are never C2 servers (internal / lab infra).
	const beacon_local_nets: set[subnet] = {
		192.168.217.0/24,   # LAN
		192.168.230.0/24,   # MGMT
		224.0.0.0/4,        # multicast
		255.255.255.255/32,
		[fe80::]/10, [ff00::]/8,
	} &redef;
	## Destination ports never considered (any responder).
	const beacon_ignore_ports: set[port] = { 123/udp, 67/udp, 68/udp, 5353/udp } &redef;
	## (responder, port) pairs never considered: the DNS resolvers used by the LAN.
	const beacon_ignore_resp: set[addr, port] = {
		[192.168.217.2, 53/udp], [192.168.217.2, 53/tcp],
		[192.168.85.2, 53/udp],  [192.168.85.2, 53/tcp],
	} &redef;
}

## Start times of recent connections per (orig, resp, resp_p). Entries that are
## not touched for a window are dropped, so the table cannot grow without bound.
global beacon_ts: table[addr, addr, port] of vector of time &read_expire=beacon_window;

event new_connection(c: connection)
	{
	local o = c$id$orig_h;
	local r = c$id$resp_h;
	local p = c$id$resp_p;

	if ( o !in beacon_orig_nets || r in beacon_local_nets )
		return;
	if ( p in beacon_ignore_ports || [r, p] in beacon_ignore_resp )
		return;
	if ( get_port_transport_proto(p) == icmp )
		return;

	local t = c$start_time;
	local old: vector of time = vector();
	if ( [o, r, p] in beacon_ts )
		old = beacon_ts[o, r, p];

	# Keep only the last beacon_min_conns starts that are inside the window.
	local keep: vector of time = vector();
	local first = |old| >= beacon_min_conns ? |old| - beacon_min_conns + 1 : 0;
	local i = first;
	while ( i < |old| )
		{
		if ( t - old[i] <= beacon_window )
			keep += old[i];
		++i;
		}
	keep += t;
	beacon_ts[o, r, p] = keep;

	if ( |keep| < beacon_min_conns )
		return;

	local n = |keep| - 1;   # number of gaps
	local sum = 0.0;
	local j = 1;
	while ( j < |keep| )
		{
		sum += interval_to_double(keep[j] - keep[j - 1]);
		++j;
		}
	local mean = sum / n;
	if ( mean < interval_to_double(beacon_min_mean) || mean > interval_to_double(beacon_max_mean) )
		return;

	local var = 0.0;
	j = 1;
	while ( j < |keep| )
		{
		local d = interval_to_double(keep[j] - keep[j - 1]) - mean;
		var += d * d;
		++j;
		}
	local cv = sqrt(var / n) / mean;
	if ( cv >= beacon_max_cv )
		return;

	NOTICE(Notice::Info($note=C2_Beacon,
	                    $conn=c,
	                    $src=o, $dst=r, $p=p,
	                    $n=|keep|,
	                    $msg=fmt("C2 beaconing: %s -> %s:%s, %d connections, mean interval %.2f s, CV %.3f",
	                             o, r, p, |keep|, mean, cv),
	                    $sub=fmt("mean=%.2fs cv=%.3f", mean, cv),
	                    $identifier=cat(o, r, p),
	                    $suppress_for=beacon_suppress));
	}

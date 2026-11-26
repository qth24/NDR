##! NDR: DNS tunneling / exfiltration detection
##! (MITRE T1071.004 Application Layer Protocol: DNS; TA0010 / T1048.003).
##!
##! Per (client, base domain = last 2 labels of the query), within dns_window:
##!   a) number of DISTINCT query names >= dns_unique_threshold, or
##!   b) number of queries carrying a label of >= dns_long_label_len chars with
##!      Shannon entropy (find_entropy BiF, bits/char) >= dns_long_label_entropy
##!      reaches dns_long_query_threshold.
##! Raises NDR::DNS_Tunneling with src = client, dst = DNS server asked,
##! sub = base domain.
##!
##! Calibration 2026-11-22: normal victim traffic peaks at 9 distinct names/min
##! (ubuntu.com, via 192.168.85.2), max label 10 chars. The simulator sends
##! 53-char base32 labels (entropy ~4.5) at 5 q/s.

@load base/frameworks/sumstats
@load base/frameworks/notice
@load base/protocols/dns

module NDR;

export {
	redef enum Notice::Type += {
		## Many unique / long high-entropy names under one base domain.
		DNS_Tunneling,
	};

	const dns_window: interval = 60 secs &redef;
	const dns_unique_threshold: double = 30 &redef;
	const dns_long_label_len: count = 40 &redef;
	const dns_long_label_entropy: double = 3.5 &redef;
	const dns_long_query_threshold: double = 5 &redef;
	const dns_suppress: interval = 5 min &redef;

	## Base domains (last 2 labels) never counted.
	const dns_ignore_domains: set[string] = {
		"ubuntu.com", "canonical.com", "launchpad.net", "snapcraft.io",
		"kali.org", "debian.org", "ntp.org", "fwupd.org",
		"in-addr.arpa", "ip6.arpa",
	} &redef;

	## Base domain of a query: its last two labels (lower case).
	global base_domain: function(q: string): string;
}

## DNS server most recently asked by (client, base domain); used as notice dst.
global dns_server_for: table[addr, string] of addr &create_expire=10 min;

function base_domain(q: string): string
	{
	local labels = split_string(to_lower(q), /\./);
	# a trailing dot leaves an empty last element
	if ( |labels| > 0 && labels[|labels| - 1] == "" )
		labels = labels[0:|labels| - 1];
	if ( |labels| <= 2 )
		return join_string_vec(labels, ".");
	return cat(labels[|labels| - 2], ".", labels[|labels| - 1]);
	}

function dns_notice(key: SumStats::Key, why: string)
	{
	local dst: addr = 0.0.0.0;
	if ( [key$host, key$str] in dns_server_for )
		dst = dns_server_for[key$host, key$str];
	NOTICE(Notice::Info($note=DNS_Tunneling,
	                    $src=key$host, $dst=dst,
	                    $sub=key$str,
	                    $msg=fmt("DNS tunneling: %s -> %s, base domain %s: %s", key$host, dst, key$str, why),
	                    $identifier=cat(key$host, key$str),
	                    $suppress_for=dns_suppress));
	}

event zeek_init()
	{
	local ru = SumStats::Reducer($stream="ndr.dns.names", $apply=set(SumStats::HLL_UNIQUE));
	SumStats::create(SumStats::SumStat(
		$name="ndr-dns-unique-names",
		$epoch=dns_window,
		$reducers=set(ru),
		# Zeek 9.0 SumStats: without epoch_result the epoch never resets.
		$epoch_result(ts: time, key: SumStats::Key, result: SumStats::Result) = { },
		$threshold_val(key: SumStats::Key, result: SumStats::Result) =
			{ return result["ndr.dns.names"]$hll_unique + 0.0; },
		$threshold=dns_unique_threshold,
		$threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
			{
			dns_notice(key, fmt(">= %d distinct names in %s", result["ndr.dns.names"]$hll_unique, dns_window));
			}));

	local rl = SumStats::Reducer($stream="ndr.dns.long", $apply=set(SumStats::SUM));
	SumStats::create(SumStats::SumStat(
		$name="ndr-dns-long-labels",
		$epoch=dns_window,
		$reducers=set(rl),
		$epoch_result(ts: time, key: SumStats::Key, result: SumStats::Result) = { },
		$threshold_val(key: SumStats::Key, result: SumStats::Result) =
			{ return result["ndr.dns.long"]$sum; },
		$threshold=dns_long_query_threshold,
		$threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
			{
			dns_notice(key, fmt("%.0f queries with labels >= %d chars and entropy >= %.1f in %s",
			                    result["ndr.dns.long"]$sum, dns_long_label_len,
			                    dns_long_label_entropy, dns_window));
			}));
	}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	if ( query == "" )
		return;
	local base = base_domain(query);
	if ( base in dns_ignore_domains )
		return;

	local client = c$id$orig_h;
	local key = SumStats::Key($host=client, $str=base);
	dns_server_for[client, base] = c$id$resp_h;

	SumStats::observe("ndr.dns.names", key, SumStats::Observation($str=to_lower(query)));

	for ( _, label in split_string(query, /\./) )
		{
		if ( |label| >= dns_long_label_len &&
		     find_entropy(label)$entropy >= dns_long_label_entropy )
			{
			SumStats::observe("ndr.dns.long", key, SumStats::Observation($num=1));
			break;
			}
		}
	}

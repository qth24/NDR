##! NDR: port scan detection (distinct destination ports per source).
##! Only useful for sources whose traffic reaches the Sensor unfiltered
##! (LAN / MGMT). Scans from WAN are cut by pfSense; those are detected
##! from the pfSense firewall log instead.

@load base/frameworks/sumstats
@load base/frameworks/notice

module NDR;

export {
	redef enum Notice::Type += {
		Port_Scan,
	};

	## Distinct destination ports from one source within scan_window.
	const scan_port_threshold: double = 20 &redef;
	const scan_window: interval = 60 secs &redef;
	const scan_suppress: interval = 1 min &redef;
}

event zeek_init()
	{
	local r = SumStats::Reducer($stream="ndr.scan.port", $apply=set(SumStats::UNIQUE, SumStats::SAMPLE), $num_samples=3);
	SumStats::create(SumStats::SumStat(
		$name="ndr-port-scan",
		$epoch=scan_window,
		$reducers=set(r),
		# Zeek 9.0 SumStats only resets counters / reschedules the epoch when
		# an epoch_result callback exists (non-cluster.zeek do_finish_epoch).
		$epoch_result(ts: time, key: SumStats::Key, result: SumStats::Result) = { },
		$threshold_val(key: SumStats::Key, result: SumStats::Result) =
			{ return result["ndr.scan.port"]$unique + 0.0; },
		$threshold=scan_port_threshold,
		$threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
			{
			local rr = result["ndr.scan.port"];
			NOTICE(Notice::Info($note=Port_Scan,
			                    $src=key$host,
			                    $msg=fmt("Port scan: %s contacted %d distinct ports in %s",
			                             key$host, rr$unique, scan_window),
			                    $identifier=cat(key$host),
			                    $suppress_for=scan_suppress));
			}));
	}

event new_connection(c: connection)
	{
	local p = c$id$resp_p;
	if ( get_port_transport_proto(p) == icmp )
		return;
	SumStats::observe("ndr.scan.port", SumStats::Key($host=c$id$orig_h),
	                  SumStats::Observation($str=cat(p)));
	}

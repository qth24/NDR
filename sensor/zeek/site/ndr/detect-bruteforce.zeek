##! NDR: SSH and FTP brute-force detection.
##! SSH: counts failed authentication attempts as they happen
##!      (ssh_auth_attempted with authenticated=F, Zeek's size heuristic), plus
##!      SSH connections that ended with no authentication attempt at all, i.e.
##!      refused by the server (OpenSSH 10.x PerSourcePenalties closes them
##!      before its banner). Calibration (hydra -t 4, OpenSSH 10.2): 5 attempts
##!      per connection, then most new connections are refused.
##! FTP: counts server replies with code 530 (Login incorrect).
##! Raises NDR::SSH_Bruteforce / NDR::FTP_Bruteforce with $src = attacker.

@load base/frameworks/sumstats
@load base/frameworks/notice
@load base/protocols/ssh
@load base/protocols/ftp

module NDR;

export {
	redef enum Notice::Type += {
		SSH_Bruteforce,
		FTP_Bruteforce,
	};

	## Failed SSH auth attempts + refused SSH connections from one source within ssh_window.
	const ssh_fail_threshold: double = 10 &redef;
	const ssh_window: interval = 60 secs &redef;

	## FTP 530 replies to one source within ftp_window before a notice.
	const ftp_fail_threshold: double = 10 &redef;
	const ftp_window: interval = 60 secs &redef;

	## Do not raise the same notice for the same source more often than this.
	const bruteforce_suppress: interval = 1 min &redef;
}

event zeek_init()
	{
	local r_ssh = SumStats::Reducer($stream="ndr.ssh.fail", $apply=set(SumStats::SUM, SumStats::SAMPLE), $num_samples=3);
	SumStats::create(SumStats::SumStat(
		$name="ndr-ssh-bruteforce",
		$epoch=ssh_window,
		$reducers=set(r_ssh),
		# Zeek 9.0 SumStats only resets counters / reschedules the epoch when
		# an epoch_result callback exists (non-cluster.zeek do_finish_epoch).
		$epoch_result(ts: time, key: SumStats::Key, result: SumStats::Result) = { },
		$threshold_val(key: SumStats::Key, result: SumStats::Result) =
			{ return result["ndr.ssh.fail"]$sum; },
		$threshold=ssh_fail_threshold,
		$threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
			{
			local r = result["ndr.ssh.fail"];
			local target = |r$samples| > 0 && r$samples[0]?$str ? r$samples[0]$str : "?";
			NOTICE(Notice::Info($note=SSH_Bruteforce,
			                    $src=key$host,
			                    $msg=fmt("SSH brute force: %d failed/refused SSH logins from %s in %s (target %s)",
			                             double_to_count(r$sum), key$host, ssh_window, target),
			                    $sub=target,
			                    $identifier=cat(key$host),
			                    $suppress_for=bruteforce_suppress));
			}));

	local r_ftp = SumStats::Reducer($stream="ndr.ftp.fail", $apply=set(SumStats::SUM, SumStats::SAMPLE), $num_samples=3);
	SumStats::create(SumStats::SumStat(
		$name="ndr-ftp-bruteforce",
		$epoch=ftp_window,
		$reducers=set(r_ftp),
		# Zeek 9.0 SumStats only resets counters / reschedules the epoch when
		# an epoch_result callback exists (non-cluster.zeek do_finish_epoch).
		$epoch_result(ts: time, key: SumStats::Key, result: SumStats::Result) = { },
		$threshold_val(key: SumStats::Key, result: SumStats::Result) =
			{ return result["ndr.ftp.fail"]$sum; },
		$threshold=ftp_fail_threshold,
		$threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
			{
			local r = result["ndr.ftp.fail"];
			local target = |r$samples| > 0 && r$samples[0]?$str ? r$samples[0]$str : "?";
			NOTICE(Notice::Info($note=FTP_Bruteforce,
			                    $src=key$host,
			                    $msg=fmt("FTP brute force: %d failed logins (530) from %s in %s (target %s)",
			                             double_to_count(r$sum), key$host, ftp_window, target),
			                    $sub=target,
			                    $identifier=cat(key$host),
			                    $suppress_for=bruteforce_suppress));
			}));
	}

event ssh_auth_attempted(c: connection, authenticated: bool)
	{
	if ( ! authenticated )
		SumStats::observe("ndr.ssh.fail", SumStats::Key($host=c$id$orig_h),
		                  SumStats::Observation($str=cat(c$id$resp_h)));
	}

event connection_state_remove(c: connection)
	{
	# refused before any authentication attempt (no auth result, no attempts)
	if ( c?$ssh && ! c$ssh?$auth_success && c$ssh$auth_attempts == 0 )
		SumStats::observe("ndr.ssh.fail", SumStats::Key($host=c$id$orig_h),
		                  SumStats::Observation($str=cat(c$id$resp_h)));
	}

event ftp_reply(c: connection, code: count, msg: string, cont_resp: bool)
	{
	if ( code == 530 )
		SumStats::observe("ndr.ftp.fail", SumStats::Key($host=c$id$orig_h),
		                  SumStats::Observation($str=cat(c$id$resp_h)));
	}

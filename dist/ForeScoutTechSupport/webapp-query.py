#!/usr/bin/env python3
"""
webapp-query.py -- SSH forced-command wrapper for the forescout-lookup
web app's restricted key.

Deployed on the EM (see EM_IP below, detected live via `hostname -I` rather
than hardcoded, since an EM's IP can change over its lifetime) at
/root/scripts/webapp-query/webapp-query.py.
The corresponding authorized_keys line pins every connection using this
key to run ONLY this script:

    command="/root/scripts/webapp-query/webapp-query.py",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ssh-rsa AAAA...

SSH sets $SSH_ORIGINAL_COMMAND to whatever the client actually asked
for; this script ignores everything else and validates that string
against a strict allow-list before doing anything. This is a command
allow-list, not a privilege reduction -- fstool/psql both require root,
so this still runs as root on the EM. What it restricts is WHAT can be
asked for, not what privilege level does the asking.

Verbs (see the plan this was built from, forescout-lookup):
    lookup <ip>            read-only: physical location, wired/wireless
                            verdict, np_action history (rule names and
                            action params resolved), arp_list decode
    debugsetappliance <target> <spec> <case_ref>
                            per-plugin debug control, addressed by target
                            box (the EM or a specific appliance IP, never
                            resolved from a host's own IP -- the UI
                            dedupes plugin/appliance pairs across however
                            many looked-up hosts share a box, e.g. two
                            hosts on the same switch appliance need only
                            one "sw" row). spec is one or more
                            "<plugin>:<level>:<minutes>" triples (comma
                            separated; plugin shape-checked, level 0-12,
                            minutes 1-1440) -- target and every plugin
                            name are both checked against live ground
                            truth (resolve_target/get_installed_plugins)
                            before anything runs. Reused for both
                            enabling (a duration) and disabling
                            immediately (level 0 -- confirmed live this
                            actually clears conf.debug.until, not just
                            shortens the timer). case_ref is "-" for none
                            -- only ever real when this is the tech-
                            support proceed flow's own debug-enable step;
                            when given, the command actually run is
                            appended to TS_LOG_PATH (see
                            techsupportlogtail). The standalone Debug
                            panel and scheduled-debug jobs always send "-"
    tracelist <target>     read-only -- every FSTrace.category.<name> line
                            in /usr/local/forescout/etc/fstrace.properties
                            on target (EM or a specific appliance), each
                            with its live enabled/level state plus that
                            box's captured-once default alongside (the
                            first-ever call for a target snapshots the
                            file's then-current state as "default" and
                            persists it permanently -- David's ask,
                            2026-08-26, "Advanced Trace"). '#' prefix =
                            disabled (falls back to FSTrace.defaultLevel)
    tracedefaults <target>  read-only -- just the captured-once default
                            snapshot for target (capturing it now if this
                            is genuinely the first call), no live state.
                            Used by the auto-revert timer to know exactly
                            what to set things back to
    traceset <target> <category:on|off:level,...>
                            edits fstrace.properties on target -- every
                            category name is validated against that box's
                            OWN live file before any write happens (one
                            bad name fails the whole request). The file is
                            0444; chmod'd writable just long enough to
                            write the new content, then chmod'd back
    techsupportpreview <ip,ip,...> <level> <minutes> <selected_plugins> <selected_dbtables> <company> <send> <case_ref>
                            read-only -- returns the exact command
                            sequence techsupportcollect (plus the
                            debug-enable the caller fires just before
                            it) would run for these hosts/level/minutes/
                            case_ref, without executing anything. Every
                            relevant plugin, across every given host,
                            that resolves to the same target box appears
                            as ONE combined bundle for that box, not one
                            per plugin or per host
    techsupportcollect <ip,ip,...> <minutes> <selected_plugins> <selected_dbtables> <company> <send> <case_ref>
                            build tech-support bundle(s) scoped to the
                            relevant plugin(s) of one or more hosts --
                            assumes the caller already enabled debug on
                            each one and waited; does not itself enable
                            debug or wait. Every relevant plugin, across
                            every given host, that resolves to the same
                            target box collects in ONE combined bundle
                            for that box (fstool's own repeated -p, one
                            invocation); each contributing host's own
                            `fstool hostinfo` dump is attached via
                            fstool's own --attach-file, and any selected
                            significant table(s) (from `fstool db
                            diskspace`, e.g. source_log, hostinfo) via
                            fstool's own --dbtable, inline in the same
                            invocation -- re-validated per target against
                            that box's own live `db diskspace` list, since
                            a table valid on one box can be invalid on
                            another. selected_plugins is "-" for the
                            full auto-detected set, else
                            "<target>:<plugin>,..." to restrict to only
                            those explicitly checked (still only ever
                            narrows the real detected set, never injects
                            an arbitrary plugin). selected_dbtables is
                            "-" for none, else "<target>:<table>,..." --
                            same per-target re-validation as above.
                            company is "-" for DEFAULT_COMPANY, else
                            [A-Za-z0-9._-]{1,60} -- fstool's own
                            -company value (David's ask, an editable
                            override for what used to be hardcoded).
                            case_ref is "-" for
                            none, else [A-Za-z0-9_-]{1,40} -- threaded
                            into each bundle's -comment, and every
                            finished bundle (plus its commands-log
                            companion) is moved onto the EM's own
                            /shared/shared/case/<case_ref>/<target>/ --
                            pulled via scp from an appliance (then
                            deleted at the source), or just moved
                            locally if it was already built on the EM.
                            send is "1" to add fstool's own --send flag
                            alongside --pack ("Send support bundle
                            directly to Forescout", David's ask,
                            2026-08-26), "0" to omit it -- confirmed live
                            via `fstool help tech-support` that --send
                            and --pack are listed together, not
                            documented as mutually exclusive
    techsupportempreview <duration> <company> <send> <case_ref>
                            read-only -- the exact command sequence
                            techsupportem would run for this duration/
                            company/send/case_ref (David's ask: no EM
                            preview should ever be hand-approximated
                            text in a different file again -- caught
                            live 2026-08-25 that app.py's old hand-
                            written EM preview had drifted, wrong
                            -comment value, missing mkdir -p, one
                            combined mv shown instead of the real two
                            separate ones)
    techsupportem <duration> <company> <send> <case_ref>
                            a general EM-wide tech-support bundle (no
                            host to derive a relevant-plugin list from,
                            so fstool's own default category set, no -p)
                            -- same case-reference/centralize-onto-
                            /shared/shared treatment as techsupportcollect.
                            send: see techsupportpreview above
    techsupportwindowappliance <target> <start_epoch>:<end_epoch> <plugin,plugin,...> <case_ref>
                            same idea as techsupportcollect, but appliance-
                            addressed like debugsetappliance and scoped
                            to an explicit historical time window
                            (fstool's own -t utc:X -t utc:Y range)
                            instead of a rolling "last 1h" -- used when a
                            requested debug capture window is entirely in
                            the past, since debug itself can never be
                            backdated
    techsupportlogtail      no args -- returns the tail (capped,
                            TS_LOG_TAIL_BYTES) of TS_LOG_PATH
                            (/tmp/ForeScoutTech-Support.log on the EM),
                            the running log of every real command the
                            tech-support proceed flow actually executes
                            (debug-enable, fstool hostinfo/tech-support/
                            --dbtable, centralize mkdir/scp/rm/split),
                            each line tagged "[case_ref]". David's ask,
                            2026-08-26: a popup window polls this so the
                            commands are visible live, not just after the
                            whole build finishes
    techsupportlogclear     no args -- truncates TS_LOG_PATH to empty.
                            David's ask, 2026-08-26: a Clear button (with
                            a y/n confirm client-side) for each log-
                            history section; this is the one that lives
                            on the EM rather than in the app's own /data
    lookuplogtail           no args -- returns the tail (capped,
                            LOOKUP_LOG_TAIL_BYTES) of LOOKUP_LOG_PATH
                            (lookup-debug.log, next to this script on the
                            EM), a per-lookup diagnostic trace (resolved
                            mode/appliance, per-target timing for every
                            plugin/database check, which plugin candidates
                            were found or skipped and why, any unhandled
                            exception). David's ask, 2026-09-11: a remote
                            site can't hand over a live SSH session when a
                            lookup silently comes back empty, so this
                            needs to be retrievable through the app itself
    lookuplogclear          no args -- truncates LOOKUP_LOG_PATH to empty,
                            same reasoning as techsupportlogclear
    policytree              every top-level policy folder/rule tree (from
                            nptree.xml + nprules.xml), cached on disk --
                            static structure, no IP needed
    lastchecked <ip>        just the most-recently-evaluated rule_id(s)
                            for this host (from eval_status, the record
                            of every rule *evaluated*, not just ones
                            that fired an action) -- cheap
    roaming <ip> <N>d       switches/ports and wireless APs the host was
                            connected to inside the window (1d-28d), with
                            counts and connected time -- replays the managing
                            appliance's source_log (time-bounded, never
                            unbounded)
    matched <ip> <N><h|d|w> distinct rule_ids matched (np_action fired,
                            or eval_status matched) within a real time
                            window -- e.g. "matched 203.0.113.10 3d" --
                            drives the "show only matched & enabled"
                            tree filter's adjustable window
    rawfields <ip>          the full raw hostinfo property dump (every
                            field, not the curated lookup subset) --
                            lazy-loaded by the UI, can run 1000+ fields
    hostinfo <ip>           the raw `fstool hostinfo` TEXT exactly as the
                            CLI prints it (Live Analyze "Host info"
                            download, David 2026-09-18)
    arplist <ip>            just the ARP decode table (appliance, arp
                            source, resolved IP, MAC, OUI vendor,
                            arp/mac resolve times) -- lightweight, backs
                            the table's own auto-refresh poll rather than
                            re-fetching the full lookup payload
    appliances               every appliance the EM knows about (reg
                            table) with live online/offline status
                            (fstool oneach) -- no args needed
    runshowerrors <target> <duration>
                            runs `fstool tech-support -t <duration>
                            --review --show-errors` on target (EM or a
                            managed appliance) and returns the parsed
                            errors/<category>/summary.txt tree -- a real,
                            unscoped snapshot that runs several minutes,
                            not a quick check; duration is <N>m or <N>h
    pluginlist <target>     installed plugins on target alone, no host
                            lookup involved -- drives the Live Analyze
                            tab's own plugin checklist/debug controls
    analyzeadm <target> <bundle|-> <window> <switch_filter|-> <top_n>
    <spike_n> <stale_days>  runs high-admission-trace.sh's `analyze`
                            mode live against target, or against a
                            bundle already centralized on this EM
                            (bundle path, same shape as
                            techsupportdownload/_cleanup) -- the script's
                            own text is piped in over stdin, not
                            deployed per-appliance
    techsupporttargetcollect <target> <plugin,...|-> <Nm|Nh> <company> <0|1 send> <case_ref|->
                            estate mode: collect one bundle on an explicit
                            appliance/EM with an explicit plugin list
    dbcheck                 no args -- every box's Postgres table list
                            with sizes (catalogue only, no scans); the
                            Appliances tab's Database check compares them
    licenseusage            no args -- every licence's capacity and used
                            count on this EM (Live Analyze tab's License
                            Usage): the module status cache plus
                            fstool check_license / get_licensing_mode.
                            Read-only; never calc_license_status, which
                            restarts the RMS server
    analyzetap <target> <window|all> <top_n> <history_days>
                            runs high-admission-trace.sh's `tap` mode
                            live against target: which endpoints keep it
                            in Admission TAP control. Same stdin-piped
                            script; plugin@<node id> decoded to names
    pluginlogszip <target> <plugin,...> <start>:<end>
                            tar.gz (raw bytes, BEGIN-BINARY) of the named
                            plugin(s)' own log directory, filtered to
                            files modified in the given epoch window --
                            the Live Analyze tab's "download the raw logs
                            for the debug window just captured" button
    bundleupload <filename> reads a bundle's raw bytes off stdin, writes
                            it to a fixed uploads directory -- Upload &
                            Review Bundle tab, for a bundle this app
                            never built itself. filename must end
                            .tgz/.tar.gz -- see UPLOAD_FILENAME_RE
    bundleuploadcleanup <path>
                            deletes one uploaded bundle -- same
                            reasoning as techsupportcleanup, scoped to
                            the uploads directory only
    bundleuploadlist        no args -- every bundle currently in the
                            uploads directory (name, size, mtime)
    bundlepartappend <filename> <index> <count> <size>
                            one part (0-based index) of a split bundle,
                            off stdin, appended in order onto
                            <filename>.joining in the uploads directory
    bundlepartfinish <filename> <count>
                            all parts in: gzip-header check, renamed to
                            <filename> in the uploads directory
    bundlepartabort <filename>
                            discards a half-finished join
    bundleroam <path> <mac|ip>
                            where one device was seen connected, from that
                            bundle's own logs (bundle-correlate.py --roaming)
    bundlecorrelate <path>[,<path>...] <gap_s> <context_s> <top_n>
                            runs bundle-correlate.py over 1-8 bundles
                            together (EM + appliance): clock alignment,
                            EM<->appliance disconnect timeline from both
                            sides' Trace_cu, then an error/performance
                            sweep of every log. Same path whitelist as
                            analyzeadm; streams the archives, never
                            unpacks to disk
    getadmincidr           no args -- the source CIDR currently allowed
                            through this EM's firewall to the app's own
                            HTTPS port (from admin_cidr.state, written by
                            this same verb and by Deploy.sh)
    setadmincidr <cidr>     re-applies the app's own firewall hook
                            (fstool fw delhook + addhook, same pair
                            Deploy.sh's own step 5 runs) restricted to
                            <cidr> instead of requiring a redeploy.
                            David's ask, 2026-09-14 -- a GUI Setup page

Every code path here re-derives which plugin(s)/appliance(s) actually
matter for the given host from live data -- it never assumes the
appliance that answers `fstool hostinfo` locally on the EM is the same
appliance that owns the record. Same three-way assigned-to branch
(this appliance / another appliance / the EM itself) used by
client-activity-log.sh and documented in Host Connection Detail
Analysis.
"""
import base64
import concurrent.futures
import glob
import hashlib
import html
import io
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import time
import traceback
import xml.etree.ElementTree as ET
import zipfile

IP_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
IP_RE = rf"{IP_OCTET}(?:\.{IP_OCTET}){{3}}"

# A managed target (the EM or a specific appliance) may be addressed by
# IP or, on some deployments, by DNS hostname -- the EM's own reg table
# (get_node_map) can hold either. Confirmed live 2026-09-14: every
# target-taking verb's dispatch pattern below required IP_RE, rejecting
# a real, working hostname target (e.g. appliance1.example.com) before
# resolve_target ever got a chance to match it against the reg table's
# own (hostname-shaped) address value -- not a DNS problem, this
# dispatcher's own shape check was just IP-only. Distinct from IP_RE,
# which stays as-is for verbs addressing a HOST being looked up (always
# IP-addressed in this app's domain, e.g. lookup/arplist/history).
# 2026-09-18: a customer estate registers appliances by SHORT name (no
# dot) -- one or more labels now; resolve_target's reg-table membership
# check remains the real gate.
HOSTNAME_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
TARGET_RE = rf"(?:{IP_RE}|{HOSTNAME_LABEL}(?:\.{HOSTNAME_LABEL})*)"

# One "<plugin>:<level>:<minutes>" triple, comma-separated list of them.
# The plugin name here is only shape-validated (safe identifier charset,
# matching real Forescout plugin directory names like "sw", "dot1x",
# "nbtscan_plugin", "google_cloud_platform") -- level 0-12 (fstool itself
# enforces no upper bound at all, confirmed live it silently accepts 13+
# too; 12 is David's own practical ceiling, not something fstool rejects),
# minutes 1-1440 (24h). This is NOT the authorization check: do_debugset
# separately confirms the plugin is actually installed
# (get_installed_plugins) before running anything, since the real set of
# debuggable plugins is per-host/per-deployment, not a fixed list that
# belongs in a regex.
DEBUGSET_PLUGIN_RE = r"[a-z][a-z0-9_]{1,40}"
DEBUGSET_LEVEL_RE = r"(?:[0-9]|1[0-2])"
DEBUGSET_ITEM_RE = rf"{DEBUGSET_PLUGIN_RE}:{DEBUGSET_LEVEL_RE}:\d{{1,4}}"
DEBUGSET_SPEC_RE = rf"{DEBUGSET_ITEM_RE}(?:,{DEBUGSET_ITEM_RE})*"

# Generic fleet/system-health policy matches that appear on every host and
# every appliance/EM "primary_id" alike -- confirmed noise, filtered out of
# the policy-match history returned to the app. See Eyesight Tests.
FLEET_NOISE_RULE_NAMES = {
    "Appliances", "EM/RecEM", "EM Load Compliance",
    "Appliance Load Compliance", "Appliance Resource Utilization",
    "Appliance Policy Efficiency", "Plugin Health",
}

NPRULES_XML = "/usr/local/forescout/etc/nprules.xml"
NPTREE_XML = "/usr/local/forescout/etc/nptree.xml"
POLICY_TREE_CACHE = "/root/scripts/webapp-query/policy_tree_cache.json"

WLC_CONFIG_PATH = "/usr/local/forescout/plugin/wireless/dev_db.wifi"
# dev_db.wifi is a binary length-prefixed record, not plain tab-delimited
# text -- confirmed live via `cat -A`: "wifi_ip" is followed by control
# bytes (e.g. \x01\x00\x00\x00\x0e), not whitespace, before the actual IP
# value. A plain \s+ separator never matched. Bounded non-greedy gap
# instead of \s+, since the field name and its value sit close together
# but aren't whitespace-separated.
WLC_IP_RE = re.compile(rf"wifi_ip.{{1,20}}?({IP_RE})")


def fail(msg, code=1):
    print(json.dumps({"error": msg}))
    sys.exit(code)


LOOKUP_LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lookup-debug.log")
LOOKUP_LOG_TAIL_BYTES = 1_000_000  # generous vs TS_LOG_TAIL_BYTES's 200KB -- meant to survive until
                                    # someone at a remote site pulls it, not just one live popup session

_lookup_log_ctx = {}  # ip -> tag, set by do_lookup so every helper it calls tags its own lines


def _log_lookup(line):
    """
    Best-effort append to LOOKUP_LOG_PATH -- David's ask, 2026-09-11: a
    remote-site deployment can't hand over a live SSH session when a
    lookup silently comes back empty, so the actual sequence of what this
    script did (per-target timing, resolved mode/appliance, raw fetch
    rc/size, which plugin candidates were found or skipped and why) needs
    to survive in a file that can be pulled back and read after the fact --
    same reasoning as TS_LOG_PATH/_log_ts for tech-support builds, but for
    the plain lookup path those deliberately don't touch. Lives next to
    the script itself (not /tmp, which TS_LOG_PATH uses) so it survives a
    reboot between "it went wrong" and "someone actually looks." Never
    raises -- a logging hiccup must never break the lookup it's describing.

    A no-op unless do_lookup has marked itself active first (_lookup_log_ctx
    "active") -- get_assigned_to/get_all_targets/get_enabled_plugins/etc are
    also called by other verbs (history, matched, rawfields, arplist,
    techsupport builds...) that have nothing to do with plugin detection;
    logging unconditionally there would bury the one path this exists to
    debug in unrelated noise, same reasoning _log_ts already applies to
    keep the tech-support log free of plain lookup traffic.
    """
    if not _lookup_log_ctx.get("active"):
        return
    try:
        ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        tag = _lookup_log_ctx.get("tag", "")
        with open(LOOKUP_LOG_PATH, "a") as f:
            f.write(f"{ts} {tag}{line}\n")
    except OSError:
        pass


def run(cmd, timeout=60, input=None):
    """
    Run a local command (list form, no shell) and return (stdout, stderr,
    returncode). input, if given, is piped to the subprocess's stdin --
    for content too large to safely embed as a command-line argument
    (confirmed live: a real host's full `fstool hostinfo` dump, base64-
    encoded into an `echo ... | base64 -d` argument, blew the OS's
    argument-list-length limit -- "OSError: [Errno 7] Argument list too
    long"). Piping via stdin has no such limit and needs no encoding at
    all, since the content never touches shell argument parsing.

    Output is decoded as UTF-8 with errors="replace": a customer's lookups
    of wireless hosts all died with UnicodeDecodeError (byte 0xf3) because
    the wireless plugin's dev_db.wifi on their appliance holds a Latin-1
    accented character. One stray byte in any command's output must never
    kill the whole call -- it now shows as U+FFFD and parsing carries on.
    """
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, input=input,
        )
        return p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired:
        return "", f"timed out after {timeout}s", 1


_APPLIANCE_HOST_RE = re.compile(rf"^{IP_RE}$")
_dns_server_cache = None


def _get_fstool_dns_servers():
    """
    The DNS server(s) Forescout itself is configured to use for resolving appliance/EM
    hostnames (`fstool dns -l`) -- David's ask, 2026-08-28: a customer whose appliances/EM
    are addressed by DNS name (not IP, unlike every environment this app has been tested
    against so far) reported the app failing to reach appliances entirely. Confirmed live on
    this lab EM that the box's own OS-level resolver (/etc/resolv.conf, a local 127.0.0.1
    stub here) is a *different* thing from what `fstool dns -l` reports -- Forescout's own
    engine resolving appliance names correctly is no guarantee a plain `ssh`/`scp` subprocess
    (which uses the OS resolver) will too. Cached for this process's lifetime -- fstool's own
    DNS config doesn't change mid-request. Never raises: any failure here just means no
    fstool-sourced servers were found, and _resolve_target_host falls back further.
    """
    global _dns_server_cache
    if _dns_server_cache is not None:
        return _dns_server_cache
    try:
        out, err, rc = run(["fstool", "dns", "-l"], timeout=10)
        _dns_server_cache = re.findall(rf"^({IP_RE})$", out, re.M)
    except Exception:
        _dns_server_cache = []
    return _dns_server_cache


def _resolve_target_host(host):
    """
    Returns host unchanged if it's already a literal IPv4 address -- the case in every
    environment this app has run in so far, zero behavior change. Otherwise resolves it as a
    hostname: first against the DNS server(s) fstool itself is configured to use (see
    _get_fstool_dns_servers -- the authoritative source for how Forescout resolves its own
    managed appliances/EM), falling back to this box's plain OS-level resolver only if that
    doesn't produce an answer. Returns the original host unchanged (letting the actual
    ssh/scp call attempt its own resolution and fail with a clear error) if nothing here can
    resolve it either -- never silently substitutes something wrong. `dig` may not exist on
    every box this ever runs on, so that path is skipped (not fatal) if it's missing.
    """
    if _APPLIANCE_HOST_RE.match(host):
        return host
    if shutil.which("dig"):
        for server in _get_fstool_dns_servers():
            try:
                out, err, rc = run(["dig", f"@{server}", "+short", "+time=3", "+tries=1", host], timeout=5)
            except Exception:
                continue
            m = re.search(rf"^({IP_RE})$", out.strip(), re.M)
            if m:
                return m.group(1)
    try:
        return socket.gethostbyname(host)
    except OSError:
        return host


def ssh_appliance(appliance_ip, remote_cmd, timeout=60, input=None):
    """
    SSH from the EM to a managed appliance and run remote_cmd.
    Uses the EM's own existing pre-shared root trust to the appliances --
    the same trust client-activity-log.sh already relies on. This is a
    *different*, already-established relationship from the new restricted
    key that gets a caller into this script in the first place. input,
    if given, is piped through this SSH process's own stdin, which SSH
    transparently forwards to the remote command's stdin -- see run().

    appliance_ip may be a DNS name, not just a literal IP, in a customer
    environment -- resolved via _resolve_target_host (fstool's own DNS
    server first) before ssh ever sees it, rather than trusting ssh's own
    OS-level resolution to agree with however Forescout itself resolves
    the same name.
    """
    resolved = _resolve_target_host(appliance_ip)
    cmd = [
        "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", f"ConnectTimeout=10", f"root@{resolved}", remote_cmd,
    ]
    return run(cmd, timeout=timeout, input=input)


TS_LOG_PATH = "/tmp/ForeScoutTech-Support.log"
TS_LOG_TAIL_BYTES = 200_000  # cap what techsupportlogtail returns -- a live-poll popup, not a full download


def _log_ts(case_ref, line):
    """
    Best-effort append to TS_LOG_PATH -- David's ask, 2026-08-26: "once I
    hit the proceed button I need to see what commands are actually
    being run," logged on the EM (this script always runs there,
    whether the command itself targets the EM or hops to an appliance
    via ssh_appliance, so a plain local append covers both) and tailed
    by the app's popup window via techsupportlogtail. Deliberately only
    called from the tech-support flow's own code paths (debug-enable,
    bundle build, centralize, split) -- NOT hooked into run()/
    ssh_appliance() globally, which would also capture every plain
    lookup/policy-tree/etc call this same script serves and bury the
    tech-support commands David actually asked to see. Never raises --
    a logging hiccup must never break the real collection it's
    describing.
    """
    try:
        ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        tag = f"[{case_ref}] " if case_ref else ""
        with open(TS_LOG_PATH, "a") as f:
            f.write(f"{ts} {tag}{line}\n")
    except OSError:
        pass


def ip_to_int(ip):
    o1, o2, o3, o4 = (int(x) for x in ip.split("."))
    return (o1 << 24) | (o2 << 16) | (o3 << 8) | o4


REAL_IP_EXPR = (
    "((primary_id >> 24) & 255) || CHR(46) || ((primary_id >> 16) & 255) || CHR(46) "
    "|| ((primary_id >> 8) & 255) || CHR(46) || (primary_id & 255)"
)


def get_assigned_to(ip):
    """
    Run `fstool hostinfo <ip>` locally on the EM and parse the assigned-to
    line. Returns one of:
        ("em", None)              -- assigned-to Enterprise Manager
        ("appliance", "<ip>")     -- assigned-to a specific appliance
        (None, None)              -- couldn't determine (host unknown)
    """
    t0 = time.time()
    out, err, rc = run(["fstool", "hostinfo", ip], timeout=30)
    _log_lookup(f"get_assigned_to: fstool hostinfo (local, EM) rc={rc} elapsed={time.time()-t0:.2f}s len={len(out)}")
    text = out + err
    m = re.search(r"assigned-to,\s*Enterprise Manager", text)
    if m:
        _log_lookup("get_assigned_to: assigned-to Enterprise Manager")
        return "em", None
    # Was IP-only (r"...IP:\s*([0-9.]+)" / r"...,\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})") --
    # same bug class as APPLIANCE_ONLINE_RE and ssh_appliance's own DNS-resolution fix
    # (2026-08-28), but more fundamental: this is the very first step of nearly every
    # lookup/history/matched/rawfields call, so on a DNS-named-appliance environment
    # (confirmed live in a customer environment) this alone would return (None, None) -- "couldn't
    # determine" -- for every single host, before ssh_appliance ever gets a chance to
    # resolve anything. Now matches a hostname or an IP either way.
    m = re.search(r"assigned-to,\s*(?:this\s*)?\(?IP:\s*([^\s),]+)", text)
    if not m:
        m = re.search(r"assigned-to,\s*([^\s,)]+)", text)
    if m:
        _log_lookup(f"get_assigned_to: assigned-to appliance {m.group(1)!r}")
        return "appliance", m.group(1)
    _log_lookup(f"get_assigned_to: could not parse an assigned-to line at all -- raw text[:200]={text[:200]!r}")
    return None, None


def parse_hostinfo_lines(raw):
    """
    Parse `fstool hostinfo` output into a list of dicts. Each real line is:
        <ip>, <epoch>, <date>, <field_name>, <value>, (<source>), <flag>, <status-or-epoch>
    -- i.e. TWO comma-separated fields after the parenthesized source, not
    one (a genuine bug fixed here after seeing polluted values in the
    first real test: everything after the source paren was landing back
    inside "value" because the old regex assumed only one trailing field).
    Value itself is taken as everything before the first "(...)" group;
    the tail after that group is split on commas, and the LAST non-empty
    token is treated as status (matching the err-code checks used by
    classify_wired_wireless -- e.g. "sw_locate_mac_failed:err" always
    shows up as that final token when value is "???").
    """
    fields = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or "," not in line:
            continue
        parts = line.split(",", 4)
        if len(parts) < 5:
            continue
        field_name = parts[3].strip()
        rest = parts[4]
        paren_match = re.search(r"\(([^()]*)\)", rest)
        if not paren_match:
            value, source, status = rest.strip(), "", ""
        else:
            value = rest[: paren_match.start()].rstrip(", ").strip()
            source = paren_match.group(1).strip()
            tail_parts = [t.strip() for t in rest[paren_match.end():].split(",") if t.strip()]
            status = tail_parts[-1] if tail_parts else ""
        epoch = int(parts[1].strip()) if parts[1].strip().isdigit() else None
        fields.append({"field": field_name, "value": value, "source": source, "status": status, "epoch": epoch})
    return fields



# Per Host Connection Detail Analysis's method: these specific fields are
# what actually indicate physical location -- not every sw_*/wifi_*-
# prefixed field. Deliberately narrow: fields like wifi_client_login
# (a plain true/false flag, not a location signal) would otherwise read
# as "real wireless data" just because they're not "???" -- caught live
# on .135's own record during this app's first real test.
SW_LOCATION_FIELDS = {
    "sw_ip", "sw_hostname", "sw_port_desc", "sw_port_alias", "sw_port_vlan",
    "sw_vendor", "sw_port_poe_desc", "sw_port_poe_power",
}
WIFI_LOCATION_FIELDS = {
    "wifi_ap_wlc", "wifi_ssid", "wifi_client_role", "wifi_client_auth",
    "wireless_netfunc_os", "wireless_netfunc_role", "wifi_ap_name",
    "wifi_bssid", "wifi_vendor",
}


def classify_wired_wireless(fields):
    """
    Wired vs wireless per Host Connection Detail Analysis's method: which
    side has *ever* carried a real (non-???) value, read via the status
    code on the ??? entries -- not just which side is populated right now.
    """
    sw_real = any(f["value"] not in ("???", "") and f["field"] in SW_LOCATION_FIELDS for f in fields)
    wifi_real = any(f["value"] not in ("???", "") and f["field"] in WIFI_LOCATION_FIELDS for f in fields)
    sw_locate_failed = any("sw_locate_mac_failed" in f["status"] for f in fields)
    wireless_locate_failed = any("wireless_locate_host_failed" in f["status"] for f in fields)

    if sw_real and not wifi_real:
        return "wired"
    if wifi_real and not sw_real:
        return "wireless"
    if sw_real and wifi_real:
        return "both"
    if wireless_locate_failed and not sw_locate_failed:
        return "wired"
    if sw_locate_failed and not wireless_locate_failed:
        return "wireless"
    return "undetermined"


def tri_state(value):
    """hostinfo booleans come through as the strings 'true'/'false'/'???'/an error status."""
    if value == "true":
        return "yes"
    if value == "false":
        return "no"
    return "unknown"


def get_field(fields, name):
    for f in fields:
        if f["field"] == name:
            return f["value"]
    return None


def _domain_managed_status(fields):
    """"Domain managed" in the Identity panel -- prefers manage_domain_strict (the same live
    "Windows Manageable Domain (Current)" check already shown separately under Host Details/General)
    over part_of_domain, which can get stuck in an unresolved error state for a long time without a
    fresh retry. Confirmed live, 2026-08-28, on a real host: part_of_domain had been stuck on
    '???' (status gen_error_service_restart:err) since 2026-07-30, while manage_domain_strict was
    fresh (today) and agreed with a live `fstool va_test -h <ip> -c manage` check on the managing
    appliance (smb/rpc/wmi all genuinely failing right now due to a hostname-resolution problem --
    "no" was the actually-correct current answer, not merely a stale field). Falls back to
    part_of_domain only if manage_domain_strict itself has no real value either."""
    strict = get_field(fields, "manage_domain_strict")
    if strict in ("true", "false"):
        return tri_state(strict)
    return tri_state(get_field(fields, "part_of_domain"))


def get_field_source(fields, name):
    for f in fields:
        if f["field"] == name:
            return f["source"]
    return None


def get_field_epoch(fields, name):
    for f in fields:
        if f["field"] == name:
            return f["epoch"]
    return None


def format_epoch(epoch):
    if epoch is None:
        return None
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(epoch)) + " UTC"


def get_connection_since(fields, verdict):
    """
    When did the host's *current* physical connection actually start --
    not just "when was this record last touched." Real gap found live:
    a host's policy_history can span a completely different physical
    connection than its current state (e.g. wired 802.1x/MAB activity
    from days ago, but currently tracked only via SecureConnector with
    no live switch data at all) -- confirmed against a real Console
    export for .253 before building this. Returns the epoch the current
    connection-defining field was last set, or None if genuinely unknown.
    """
    if verdict in ("wired", "both"):
        if get_field(fields, "sw_port_connected") == "connected":
            e = get_field_epoch(fields, "sw_port_connected")
            if e:
                return e
    if verdict in ("wireless", "both"):
        status = get_field(fields, "wifi_client_status")
        if status and status not in ("???", "Disassociated"):
            e = get_field_epoch(fields, "wifi_client_status")
            if e:
                return e
    # No live switch/AP data -- fall back to whatever *is* live: the
    # SecureConnector agent's own management state, then general
    # online/activity signals, in descending order of specificity.
    if get_field(fields, "manage_agent") == "true":
        e = get_field_epoch(fields, "manage_agent")
        if e:
            return e
    if get_field(fields, "online") == "true":
        e = get_field_epoch(fields, "online")
        if e:
            return e
    return get_field_epoch(fields, "active")


_node_map_cache = None


def get_node_map():
    """node_id -> appliance IP, via the EM's local `reg` table."""
    global _node_map_cache
    if _node_map_cache is not None:
        return _node_map_cache
    out, err, rc = run(["psql", "-t", "-c", "SELECT node_id, address FROM reg;"], timeout=20)
    m = {}
    for line in out.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) == 2 and parts[0]:
            m[parts[0]] = parts[1]
    _node_map_cache = m
    return m


OUI_DB_PATH = "/usr/share/hwdata/oui.txt"
# Standard hwdata-package OUI file, one entry like:
#   08-B4-D2   (hex)		Intel Corporate
# Confirmed present with identical content on the EM and both appliances --
# a local read, not a network lookup or external service.
OUI_LINE_RE = re.compile(r"^([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s+\(hex\)\s*(.+?)\s*$")

_oui_cache = None


def load_oui_map():
    """OUI (first 3 octets, hex, no separators) -> vendor name."""
    global _oui_cache
    if _oui_cache is not None:
        return _oui_cache
    m = {}
    try:
        with open(OUI_DB_PATH, encoding="utf-8", errors="replace") as f:
            for line in f:
                mm = OUI_LINE_RE.match(line)
                if mm:
                    m[mm.group(1).replace("-", "").upper()] = mm.group(2).strip()
    except OSError:
        pass
    _oui_cache = m
    return m


def mac_vendor(mac):
    """
    Vendor for a MAC's OUI. Returns None for a malformed MAC or an OUI not
    in the local database (e.g. a locally administered/randomized MAC)
    rather than guessing.
    """
    hexonly = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(hexonly) < 6:
        return None
    return load_oui_map().get(hexonly[:6].upper())


def decode_arp_list(value, node_map, arp_resolved=None, mac_resolved=None):
    """
    arp_list format: "<node_id>;<arp_source_l3_ip>;<resolved_ip>;<mac>"
    possibly multiple entries separated by commas.

    arp_resolved/mac_resolved are the arp_list/mac hostinfo fields' own
    last-updated times -- field-level, not per-entry (hostinfo carries no
    per-ARP-entry timestamp) -- stamped onto every row so the UI can show
    "as of" without a second round trip.
    """
    if not value:
        return []
    out = []
    for entry in value.split(","):
        entry = entry.strip().strip("[]")
        parts = entry.split(";")
        if len(parts) != 4:
            continue
        node_id, l3_ip, resolved_ip, mac = parts
        out.append({
            "appliance": node_map.get(node_id, node_id),
            "arp_source": l3_ip,
            "resolved_ip": resolved_ip,
            "mac": mac,
            "vendor": mac_vendor(mac),
            "arp_resolved": arp_resolved,
            "mac_resolved": mac_resolved,
        })
    return out


_rule_name_cache = {}


def resolve_rule_name(rule_id, on_appliance=None):
    """Rule ID -> NAME via nprules.xml. rule_id may be empty (manual action)."""
    if not rule_id:
        return None
    if rule_id in _rule_name_cache:
        return _rule_name_cache[rule_id]
    grep_cmd = f"grep -o 'ID=\"{rule_id}\"[^>]*NAME=\"[^\"]*\"' {NPRULES_XML} | head -1"
    if on_appliance:
        out, err, rc = ssh_appliance(on_appliance, grep_cmd, timeout=20)
    else:
        out, err, rc = run(["bash", "-c", grep_cmd], timeout=20)
    m = re.search(r'NAME="([^"]*)"', out)
    name = m.group(1) if m else None
    _rule_name_cache[rule_id] = name
    return name


_action_params_cache = {}


def resolve_action_params(action_id, on_appliance=None):
    """
    An action's real configured behaviour lives in its own definition
    file, /usr/local/forescout/etc/actions/<action_id> -- e.g.
    PARAM NAME="label" VALUE="FirstMatched" for goodies_label_action, or
    PARAM NAME="authorization" VALUE="reject=dummy" for dot1x_authorize.
    Whatever the action type, this surfaces its actual PARAM name/value
    pairs generically -- including group-membership actions, whose PARAM
    would show the group -- rather than hardcoding one field name.
    """
    if not action_id:
        return {}
    if action_id in _action_params_cache:
        return _action_params_cache[action_id]
    path = f"/usr/local/forescout/etc/actions/{action_id}"
    cmd = f"cat {path} 2>/dev/null"
    if on_appliance:
        out, err, rc = ssh_appliance(on_appliance, cmd, timeout=15)
    else:
        out, err, rc = run(["bash", "-c", cmd], timeout=15)
    # The action definition XML entity-escapes control characters in its
    # VALUE attributes (e.g. a literal tab as "&#9;") -- the regex extract
    # doesn't decode that automatically, so a raw param would otherwise
    # show "&#9;" as literal text instead of the actual separator the
    # Console's own GUI renders cleanly. html.unescape covers XML's
    # standard entities (&amp; &quot; &#9; etc.) the same way.
    params = {k: html.unescape(v) for k, v in re.findall(r'PARAM NAME="([^"]*)" VALUE="([^"]*)"', out)}
    _action_params_cache[action_id] = params
    return params


# Human display names for action_name, matching the level of readability
# seen in the Console's own host log export (e.g. "802.1x Update MAR"
# rather than the raw "dot1x_update_mar"). Anything not in this map just
# falls back to its raw action_name -- not an error, just less polished.
ACTION_DISPLAY_NAMES = {
    "dot1x_update_mar": "802.1x Update MAR",
    "dot1x_authorize": "802.1x RADIUS Authorize",
    "goodies_label_action": "Label Host",
    "goodies_counter_increment": "Increment Counter",
    "snow_add_new": "Add Asset to CMDB",
    "forescout_counteract": "CounterACT Discovery",
    "sw_block": "Switch Block",
    "sw_quarantine": "Switch VLAN Quarantine",
    "sw_access_port_acl_priority": "Access Port ACL",
    "sw_acl": "Endpoint ACL",
    "dot1x_radius_log": "RADIUS Server Log",
}


def summarize_action(action_name, params):
    """
    One short, human-readable line of what this action actually
    configured -- e.g. "Restrict to: vlan:22 ..." -- built from its real
    PARAM values (see resolve_action_params), mirroring the level of
    detail the Console's own host log shows for the same event, rather
    than either a bare action_name or a full param dump (David: "remove
    the Policy Match Set" -- the old UI showed every raw param, which was
    mostly noise for things like snow_add_new's 150+ field mapping).
    """
    if not params:
        return ""
    if action_name == "dot1x_update_mar":
        authz = params.get("authz", "")
        return f"Restrict to: {authz}" if authz else f"MAR comment: {params.get('comment', '')}".strip()
    if action_name == "dot1x_authorize":
        return f"Authorization: {params.get('authorization', '')}"
    if action_name == "goodies_label_action":
        return f"Label: {params.get('label', '')}"
    if action_name == "goodies_counter_increment":
        return f"{params.get('counter_name', 'counter')} += {params.get('increment', '1')}"
    if action_name in ("sw_quarantine", "sw_block", "sw_acl", "sw_access_port_acl_priority"):
        for key in ("vlan", "acl_name", "blocking_rule"):
            if key in params:
                return f"{key}: {params[key]}"
        return ""
    if action_name == "snow_add_new":
        return f"Table: {params.get('snow_add_new_table', 'CMDB')}"
    return ""


def get_policy_history(ip, mode, appliance, window_seconds=None, limit=60, connection_since=None):
    """
    window_seconds=None keeps the old "most recent N rows" behaviour
    (used for the initial page load); a real value scopes to an actual
    time-bounded query instead (used by the `history` verb's adjustable
    period) -- not a client-side filter over an already-truncated row set.

    connection_since (epoch, from get_connection_since) flags each row
    as belonging to the host's *current* physical connection or an
    earlier one -- a real gap found live: a host's history can span a
    completely different connection than its current state (wired 802.1x
    activity from days ago on a host now only tracked via SecureConnector
    with no live switch data at all), confirmed against a real Console
    export for .253 before this was added.
    """
    int_ip = ip_to_int(ip)
    node_map = get_node_map()
    where_extra = f" AND time>={int(time.time()) - window_seconds}" if window_seconds is not None else ""
    sql = (
        f"SELECT to_char(to_timestamp(time) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS ts, "
        f"time, action_name, rule_name, rule_id, action_id, clear, clear_reason, node_id "
        f"FROM np_action WHERE primary_id={int_ip}{where_extra} ORDER BY time DESC LIMIT {limit};"
    )
    if mode == "em":
        out, err, rc = run(["psql", "-t", "-F", "|", "-c", sql], timeout=30)
        on_appliance = None
    else:
        out, err, rc = ssh_appliance(appliance, f"psql -t -F '|' -c \"{sql}\"", timeout=30)
        on_appliance = appliance

    rows = []
    for line in out.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 9 or not parts[0]:
            continue
        ts, raw_time, action_name, rule_name, rule_id, action_id, clear, clear_reason, node_id = parts
        if rule_name in FLEET_NOISE_RULE_NAMES:
            continue
        if not rule_name and rule_id:
            rule_name = resolve_rule_name(rule_id, on_appliance) or ""
        rows.append({
            "time": ts,
            "action": ACTION_DISPLAY_NAMES.get(action_name, action_name),
            "rule": rule_name or ("(manual action)" if not rule_id else rule_id),
            "rule_id": rule_id or None,
            # Raw node_id kept alongside its decoded appliance IP -- David's
            # ask: never leave a raw node ID unresolved, per the convention
            # already established in Host Connection Detail Analysis.
            "node_id": node_id or None,
            "appliance": node_map.get(node_id, node_id) if node_id else None,
            "cleared": clear == "t",
            "clear_reason": clear_reason or None,
            "change": summarize_action(action_name, resolve_action_params(action_id, on_appliance)),
            "current_connection": (
                None if connection_since is None else int(raw_time) >= connection_since
            ),
        })
    return rows


def get_wlc_ips(mode, appliance):
    """
    Per-host hostinfo's wifi_ap_wlc field isn't always populated -- confirmed
    live: shows "???" even on a host currently connected wirelessly. The
    Wireless plugin's own device config (dev_db.wifi) already knows which
    WLC(s) it's paired with -- confirmed live on two real appliances: each
    has exactly one entry, wifi_ip set to the one physical Cisco
    WLC in this deployment. Read directly from whichever box manages this
    host's wireless rather than relying on the per-host field alone.
    Returns a sorted list of distinct controller IPs found (normally one;
    only used as a fallback when there's exactly one, so this never guesses
    if a future environment adds a second WLC).
    """
    cmd = f"cat {WLC_CONFIG_PATH} 2>/dev/null"
    if mode == "em":
        out, err, rc = run(["bash", "-c", cmd], timeout=15)
    else:
        out, err, rc = ssh_appliance(appliance, cmd, timeout=15)
    return sorted(set(WLC_IP_RE.findall(out)))


def do_lookup(ip):
    # David's ask, 2026-09-11: a remote-site deployment can't hand over a
    # live SSH session when a lookup silently comes back empty, so this
    # whole call is traced to LOOKUP_LOG_PATH (tag+active set here, read by
    # every helper do_lookup calls -- see _log_lookup) and any unexpected
    # exception is logged with its traceback before propagating, rather
    # than just becoming an opaque "no output" from this script's caller.
    _lookup_log_ctx["active"] = True
    _lookup_log_ctx["tag"] = f"[{ip}] "
    t_start = time.time()
    _log_lookup("=== lookup start ===")
    try:
        return _do_lookup_inner(ip)
    except Exception:
        _log_lookup(f"UNHANDLED EXCEPTION after {time.time()-t_start:.2f}s:\n{traceback.format_exc()}")
        raise
    finally:
        _log_lookup(f"=== lookup end, total elapsed={time.time()-t_start:.2f}s ===")


def _do_lookup_inner(ip):
    mode, appliance = get_assigned_to(ip)
    if mode is None:
        fail(f"could not determine managing appliance for {ip}")

    t0 = time.time()
    if mode == "em":
        raw, err, rc = run(["fstool", "hostinfo", ip], timeout=30)
        source_box = f"Enterprise Manager ({EM_IP})"
    else:
        raw, err, rc = ssh_appliance(appliance, f"fstool hostinfo {ip}", timeout=30)
        source_box = appliance
    _log_lookup(f"hostinfo fetch ({source_box}): rc={rc} elapsed={time.time()-t0:.2f}s len={len(raw)}"
                + (f" err={err.strip()[:200]!r}" if rc != 0 else ""))

    fields = parse_hostinfo_lines(raw)
    _log_lookup(f"parsed {len(fields)} field(s) from raw hostinfo")
    verdict = classify_wired_wireless(fields)

    # Moved ahead of the wired/wireless location block (was computed
    # further down) so arp_list is already available to fold its
    # per-entry appliance into location["wired"] below -- David's ask.
    node_map = get_node_map()
    arp_resolved = format_epoch(get_field_epoch(fields, "arp_list"))
    mac_resolved = format_epoch(get_field_epoch(fields, "mac"))
    arp_list = decode_arp_list(get_field(fields, "arp_list") or "", node_map, arp_resolved, mac_resolved)

    location = {}
    if verdict in ("wired", "both"):
        location["wired"] = {
            "switch_ip": get_field(fields, "sw_ip"),
            "switch_hostname": get_field(fields, "sw_hostname"),
            "port": get_field(fields, "sw_port_desc"),
            "vlan": get_field(fields, "sw_port_vlan"),
            "port_status": get_field(fields, "sw_port_status"),
            "port_connected": get_field(fields, "sw_port_connected"),
            # Layer 2 -- same node-ID source decode already used for
            # mac_source_appliance elsewhere on this page (David's ask
            # here mirrors that existing convention): which appliance's
            # own record the switch/port data is attributed to. NOT
            # independently-verified proof of which appliance genuinely
            # polls this specific switch -- investigated live (2026-08-25)
            # and found no reliable signal for that; this is the same
            # field-source attribution already trusted and shown
            # throughout this app, not a new, stronger claim.
            "switch_source_appliance": resolve_source_appliance(get_field_source(fields, "sw_ip"), node_map),
            # Layer 3 -- every appliance that reported an ARP resolution
            # for this host (arp_list's own per-entry "appliance",
            # already computed below for the ARP decode table), deduped
            # since a host can have more than one arp_list entry.
            "arp_source_appliances": sorted(set(a["appliance"] for a in arp_list if a.get("appliance"))),
        }
    if verdict in ("wireless", "both"):
        wlc_field = get_field(fields, "wifi_ap_wlc")
        has_hostinfo_wlc = wlc_field not in (None, "", "???")
        wlc_ips = [] if has_hostinfo_wlc else get_wlc_ips(mode, appliance)
        location["wireless"] = {
            "ssid": get_field(fields, "wifi_ssid") or get_field(fields, "dot1x_ssid"),
            "ap": get_field(fields, "wifi_ap_name"),
            "wlc": wlc_field if has_hostinfo_wlc else (wlc_ips[0] if len(wlc_ips) == 1 else None),
            "wlc_source": "hostinfo" if has_hostinfo_wlc else ("wireless_plugin_config" if len(wlc_ips) == 1 else None),
            "client_status": get_field(fields, "wifi_client_status"),
        }

    connection_since = get_connection_since(fields, verdict)

    t0 = time.time()
    detected_plugins = detect_plugins(fields, mode, appliance)
    _log_lookup(f"detect_plugins: elapsed={time.time()-t0:.2f}s found={detected_plugins}")
    all_targets_result = get_all_targets()

    mac_source = get_field_source(fields, "mac")
    t0 = time.time()
    aliases, alias_failed, alias_skipped, known_boxes = get_identity_aliases(
        ip, mode, appliance, fields, targets=history_boxes(fields, mode, appliance), probe_targets=all_targets_result)
    alias_cache_write(ip, aliases, alias_failed, alias_skipped, known_boxes)
    notes = location_notes(ip, fields, verdict, aliases, all_targets_result, alias_failed, alias_skipped)
    _log_lookup(f"identity aliases: {len(aliases)} row(s), {len(notes)} note(s), elapsed={time.time()-t0:.2f}s")
    result = {
        "ip": ip,
        "identity_aliases": aliases,
        "location_notes": notes,
        "mac": get_field(fields, "mac"),
        # Raw source (e.g. "snow@<node id> []") kept alongside its
        # decoded appliance, same convention as arp_list/policy_history/
        # rawfields -- David's ask: show the MAC's source the same way the
        # ARP decode table already shows its appliance/arp_source.
        "mac_source": mac_source,
        "mac_source_appliance": resolve_source_appliance(mac_source, node_map),
        "managing_appliance": source_box,
        # Same fact as managing_appliance, but always a clean dotted-IP
        # (managing_appliance is a display string, "Enterprise Manager
        # (<EM's IP>)" for the EM case) -- added so the UI's
        # DB-table attach list (David's ask, 2026-08-26) can scope
        # itself to the same "own appliance always gets a bundle"
        # target set Round 25 guarantees server-side, without parsing
        # a display string client-side.
        "own_appliance": EM_IP if mode == "em" else appliance,
        "wired_or_wireless": verdict,
        "location": location,
        "online": get_field(fields, "online"),
        "onsite": get_field(fields, "onsite"),
        "active": get_field(fields, "active"),
        # manage_agent/domain-managed are the real fields behind what the
        # Console's own host log shows as e.g. "{Fully Trusted} Secure
        # Connector Managed NOT Domain Managed" (a "... 1.2.2.02
        # Windows Enterprise Manageability" policy) -- confirmed against a real
        # Console export for this exact host before wiring this up,
        # rather than guessed from field names alone.
        "secureconnector_managed": tri_state(get_field(fields, "manage_agent")),
        "domain_managed": _domain_managed_status(fields),
        "arp_list": arp_list,
        "connection_since": format_epoch(connection_since),
        "policy_history": get_policy_history(ip, mode, appliance, connection_since=connection_since),
        "raw_field_count": len(fields),
        "last_checked": get_last_checked_rules(ip, mode, appliance),
        # Preview of exactly what debug/tech-support could target --
        # computed here (not just after the user clicks) so the UI can
        # show it up front. Every plugin that actually has real recovered
        # data for this host, not just sw/dot1x/wireless -- checked
        # against every real box's live plugin-enabled state, not just
        # the host's own assigned box and the EM (see detect_plugins), so
        # a plugin that only runs centrally on the EM still shows up
        # rather than being silently dropped. A plugin enabled on more
        # than one box (e.g. "sw") produces one row per candidate target
        # here -- the UI's plugin table already renders each as its own
        # independently-checkable row, letting the actual source be
        # picked manually when this app can't determine it live.
        "debug_targets": [
            {"plugin": p, "target": t}
            for p, targets in detected_plugins
            for t in targets
        ],
        # Every real box (EM + every online appliance) -- not host-
        # specific, same value regardless of which host was looked up,
        # but included on every lookup response so the UI's plugin table
        # can offer a manual override to ANY known box, not just whatever
        # detect_plugins happened to auto-detect for a given plugin
        # (David's ask: a real override control, not just "pick among
        # the auto-detected candidates").
        "all_targets": all_targets_result,
        # target -> [{"name", "size"}, ...] -- the tables `fstool db
        # diskspace` reports as significant on each known box (David's
        # "Attach DB" ask -- confirmed 2026-08-26 this is fstool's own
        # curated, size-ranked table list, not a raw dump of every table
        # in the schema, and not a separate whole Postgres database
        # either). Also not host-specific; included here (rather than a
        # separate round-trip) since the panel already needs all_targets
        # from this same response. Genuinely per-box, same reasoning as
        # every other per-target list here -- confirmed live each box's
        # significant-table list differs.
        "databases": _parallel_target_map(
            all_targets_result,
            lambda t: get_databases("em" if t == EM_IP else "appliance", None if t == EM_IP else t),
        ),
    }
    print(json.dumps(result))


PLUGIN_DIR = "/usr/local/forescout/plugin"
_installed_plugins_cache = {}


def get_installed_plugins(mode, appliance):
    """
    Real installed plugin directories under /usr/local/forescout/plugin --
    the authoritative check for "is this actually a plugin fstool can
    debug/tech-support", not a guess. Cached per box (EM vs a specific
    appliance) since installed plugins don't change within one process's
    lifetime.
    """
    key = "em" if mode == "em" else appliance
    if key in _installed_plugins_cache:
        return _installed_plugins_cache[key]
    cmd = f"find {PLUGIN_DIR} -maxdepth 1 -mindepth 1 -type d -printf '%f\\n'"
    t0 = time.time()
    if mode == "em":
        out, err, rc = run(["bash", "-c", cmd], timeout=15)
    else:
        out, err, rc = ssh_appliance(appliance, cmd, timeout=15)
    plugins = set(out.split())
    _log_lookup(f"get_installed_plugins({key}): rc={rc} elapsed={time.time()-t0:.2f}s count={len(plugins)}"
                + (f" err={err.strip()[:200]!r}" if rc != 0 else ""))
    _installed_plugins_cache[key] = plugins
    return plugins


SOURCE_PLUGIN_RE = re.compile(r"^([A-Za-z0-9_]+)@")
SOURCE_BRACKET_RE = re.compile(r"\[([^\[\]]*)\]")


def _extract_source_plugins(source):
    """
    A field's source string comes in two real shapes: "name@nodeid [name]"
    when the EM resolved an actual node ID for it (the only shape this used
    to handle), and "? [name]" or "? [name1, name2]" when it didn't --
    confirmed live 2026-09-11 that the "?" shape is actually the COMMON one
    for a real host's sw/va/dot1x/ad/classification/dhclass/dpi/goodies/
    linux/nbtscan_plugin/nic/snow/wireless fields, not a rare edge case.
    The old "@"-only regex silently skipped every one of them, which is why
    detect_plugins was finding nothing for a host with genuinely rich
    plugin data despite hundreds of real, non-??? fields. Returns every
    plugin name listed in the bracket (a field can legitimately be
    attributed to more than one, e.g. "? [linux, va]"), falling back to the
    "@"-prefixed name alone when there's no bracket at all.
    """
    source = source or ""
    bracket = SOURCE_BRACKET_RE.search(source)
    if bracket:
        names = [n.strip() for n in bracket.group(1).split(",") if n.strip()]
        if names:
            return names
    m = SOURCE_PLUGIN_RE.match(source)
    return [m.group(1)] if m else []

_enabled_plugins_cache = {}
# Any real, always-installed plugin name works as the anchor -- confirmed
# live 2026-08-25 `fstool plugin <name> list`'s actual listing is
# identical no matter which real plugin name is passed (diffed
# `fstool plugin sw list` against `fstool plugin va list`, byte-identical
# output), it just needs SOME real plugin name to accept the command at
# all ("Plugin <bogus> does not exist" otherwise). "support" is a core
# plugin present on the EM and every appliance in this lab.
PLUGIN_LIST_ANCHOR = "support"


def get_enabled_plugins(mode, appliance):
    """
    plugin -> True/False, live per box via `fstool plugin <anchor> list`
    -- the real "is this plugin genuinely active here" signal, distinct
    from get_installed_plugins (directory presence). Confirmed live
    2026-08-25 (David's report on a real host): crowdstrike's
    plugin directory + a live running process + a socket exist on the EM
    AND both appliances identically, yet `fstool plugin crowdstrike
    status` reported "Plugin is up and running" only on the EM and
    "Error: CrowdStrike: not running." on both appliances -- and this
    list command's enabled=true/false state agreed, crowdstrike=true on
    the EM only. Cached per box for the process lifetime, same pattern
    as get_installed_plugins.
    """
    key = "em" if mode == "em" else appliance
    if key in _enabled_plugins_cache:
        return _enabled_plugins_cache[key]
    cmd = f"fstool plugin {PLUGIN_LIST_ANCHOR} list"
    t0 = time.time()
    if mode == "em":
        out, err, rc = run(["bash", "-c", cmd], timeout=15)
    else:
        out, err, rc = ssh_appliance(appliance, cmd, timeout=15)
    enabled = {}
    for line in out.splitlines():
        name, sep, val = line.strip().partition("=")
        if sep:
            enabled[name] = val.strip().lower() == "true"
    # Logged unconditionally, not just on slow/failed calls -- confirmed live
    # 2026-09-11 that this exact call is what silently took ~11.5s on two
    # appliances versus ~1.5s everywhere else, with
    # nothing anywhere surfacing that it had happened.
    _log_lookup(f"get_enabled_plugins({key}): rc={rc} elapsed={time.time()-t0:.2f}s count={len(enabled)}"
                + (f" err={err.strip()[:200]!r}" if rc != 0 else ""))
    _enabled_plugins_cache[key] = enabled
    return enabled


_databases_cache = {}

DATABASE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def get_databases(mode, appliance):
    """
    The tables `fstool db diskspace` reports for this box, WITH their
    reported size -- David's final word, 2026-08-26: "Not sure where you
    got all those databases from, but the only ones I need are listed by
    running the fstool db diskspace," then "can you also show the output
    of fstool db diskspace in the selected appliance section." Reconciles
    the confusing back-and-forth this feature went through the same day:
    this command's own output (`public.<table> |<size>`, confirmed live
    one real row per table, ~20 rows, sorted by size) IS a list of TABLE
    names within the default database, same granularity fstool's
    --dbtable always addressed -- not a separate Postgres database as a
    prior attempt assumed (that attempt, built around pg_dump +
    --attach-file, is fully reverted here). The real distinction David
    wanted was never "table vs whole database" -- it was "fstool's own
    curated, size-ranked significant tables (this command) vs every
    single table in the schema regardless of relevance" (the very first
    attempt, ~130 tables via a raw pg_tables query). Genuinely per-box,
    same reasoning as every other per-target list in this app --
    confirmed live each box reports its OWN top tables (e.g. `.212`
    includes band_width/of_device/users, `.213` includes portstable/
    detected_macs/policy instead). Returns a list of {"name", "size"}
    dicts in fstool's own reported order (largest first) -- that order
    is itself meaningful for the UI (which table is worth attaching),
    so kept as-is rather than re-sorted alphabetically. Cached per box
    for the process lifetime.
    """
    key = "em" if mode == "em" else appliance
    if key in _databases_cache:
        return _databases_cache[key]
    cmd = "fstool db diskspace"
    t0 = time.time()
    if mode == "em":
        out, err, rc = run(["bash", "-c", cmd], timeout=20)
    else:
        out, err, rc = ssh_appliance(appliance, cmd, timeout=20)
    seen = set()
    tables = []
    for line in out.splitlines():
        name, sep, size = line.partition("|")
        name = name.strip()
        size = size.strip()
        if not sep or not name.startswith("public."):
            continue
        name = name[len("public."):]
        if name in seen:
            continue
        seen.add(name)
        tables.append({"name": name, "size": size or None})
    _log_lookup(f"get_databases({key}): rc={rc} elapsed={time.time()-t0:.2f}s count={len(tables)}"
                + (f" err={err.strip()[:200]!r}" if rc != 0 else ""))
    _databases_cache[key] = tables
    return tables


_all_targets_cache = None


def get_all_targets():
    """
    Every real box this app can check plugin state on: the EM plus every
    appliance the EM's own reg table knows about (same source
    do_appliances uses), restricted to ones that actually answer `fstool
    oneach` so a genuinely dead appliance never stalls a lookup on a
    timeout. Two lab appliances were originally assumed dead
    when this was written -- confirmed live 2026-09-11 they actually DO
    answer `fstool oneach` (and plain SSH) now, so they pass this filter
    and get queried like any other appliance; they turned out to be slow
    at the Forescout-plugin layer specifically (see get_enabled_plugins),
    not absent. Cached for the process lifetime -- the appliance roster
    doesn't change within a single run of this script, same assumption
    already made throughout (get_node_map, get_installed_plugins).
    """
    global _all_targets_cache
    if _all_targets_cache is not None:
        return _all_targets_cache
    addresses = sorted(set(get_node_map().values()))
    t0 = time.time()
    out, err, rc = run(["fstool", "oneach", "-c", "-t", "10", "echo", "ok"], timeout=30)
    online = set(m.group(1) for m in (APPLIANCE_ONLINE_RE.match(line.strip()) for line in out.splitlines()) if m)
    _all_targets_cache = [EM_IP] + [a for a in addresses if a in online]
    _log_lookup(f"get_all_targets: fstool oneach rc={rc} elapsed={time.time()-t0:.2f}s "
                f"known={sorted(addresses)} online={sorted(online)} targets={_all_targets_cache}")
    return _all_targets_cache


def _parallel_target_map(targets, fn):
    """
    {target: fn(target)} computed concurrently across every target instead of
    one at a time -- same technique already used by do_techsupportcollect's
    _build_one bundling (subprocess.run releases the GIL while the child
    process runs, so a plain thread per target genuinely overlaps wall-clock
    time). Added 2026-09-11: two lab appliances -- previously assumed
    dead and filtered out by get_all_targets's online check -- now answer
    that check (both plain SSH and `fstool oneach`), but `fstool plugin ...
    list` takes ~11.5s on each of them versus ~1.5s on every other box.
    Querying every target sequentially (the old behavior) pushed a single
    lookup's total time to ~34s against the web app's 45s subprocess
    timeout -- an intermittent, load-dependent "plugins not found" failure
    once the appliance count/latency grew past what this was built against.
    Running every target's query at once instead bounds the wait to
    whichever single target is slowest, not their sum.
    """
    if not targets:
        return {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as executor:
        futures = {executor.submit(fn, t): t for t in targets}
        return {futures[f]: f.result() for f in concurrent.futures.as_completed(futures)}


def detect_plugins(fields, mode, appliance):
    """
    Which plugin(s) actually contributed real (non-???, non-empty) data to
    this host's own hostinfo record, and which box(es) to target debug/
    tech-support on for each -- replaces the old wired/wireless-verdict
    guess (which only ever offered sw/dot1x/wireless and missed e.g.
    crowdstrike entirely, matched purely by MAC, unrelated to connection
    medium). Confirmed live: for a real host this correctly surfaces
    crowdstrike, snow, va, ad, classification, goodies, etc alongside
    sw/dot1x whenever those plugins genuinely have data for it -- and by
    the same mechanism will surface dns_client/dhclass whenever a host
    has real DNS/DHCP-sourced fields.

    Target resolution, in priority order:

    1. **Field-source decode** (resolve_source_appliance, same node-ID
    mechanism already used for mac_source_appliance elsewhere) -- trusted
    ONLY when it points to a box OTHER than the host's own local
    appliance. Confirmed live 2026-08-25 (a real host): sw_ip/
    sw_port_desc/sw_hostname/mac are all genuinely source-attributed to
    a DIFFERENT appliance (.213) than the host's own (.212) -- real,
    precise, per-host/per-device evidence a coarse "is this plugin
    enabled anywhere" check can't produce, and exactly what David
    reported was wrong before this. A SAME-box decode is deliberately
    NOT trusted the same way -- confirmed live this is exactly how
    crowdstrike goes wrong: its EM-computed data gets synced into the
    host's local record and re-stamped with the LOCAL box's own node ID,
    making a same-box decode indistinguishable from "genuinely local"
    even when it isn't.

    2. **Live enabled-state** (get_enabled_plugins across EVERY known box,
    get_all_targets) -- the fallback whenever the field-source decode
    didn't produce a trusted cross-box answer. This is what correctly
    catches crowdstrike: its directory is installed identically
    everywhere (get_installed_plugins alone can never distinguish it),
    but it's only genuinely ENABLED on the EM in this deployment, so it
    resolves there regardless of which appliance the host itself is
    assigned to. A plugin can legitimately be enabled on MORE than one
    box at once (confirmed live: most plugins besides crowdstrike show
    enabled=true on the EM AND both appliances in this deployment) -- rather
    than silently guessing one, every genuinely-enabled candidate is
    returned so the caller can offer all of them. do_lookup's
    debug_targets ends up with one row per (plugin, candidate target)
    pair in this case, which the existing plugin-selection table already
    renders as separate, independently checkable rows -- the fallback
    David proposed for whichever plugin/host combination genuinely can't
    be resolved by either signal above.

    3. **Installed-directory check** -- last resort, only if the
    enabled-state check comes back with no candidates at all for a
    plugin that genuinely has real hostinfo data (defensive -- keeps a
    plugin from silently vanishing if `fstool plugin ... list`'s output
    format ever changes). Known on its own to be too coarse to
    distinguish anything (confirmed live: installed directories are
    identical across the EM and every appliance in this lab) -- never
    the primary signal, only a safety net.
    """
    local_target = EM_IP if mode == "em" else appliance
    installed_local = get_installed_plugins(mode, appliance)
    installed_em = installed_local if mode == "em" else get_installed_plugins("em", None)

    all_targets = get_all_targets()
    enabled_by_target = _parallel_target_map(
        all_targets,
        lambda t: get_enabled_plugins("em" if t == EM_IP else "appliance", None if t == EM_IP else t),
    )
    node_map = get_node_map()

    found = {}
    for f in fields:
        if f["value"] in ("???", "", None):
            continue
        for plugin in _extract_source_plugins(f["source"]):
            if plugin in found:
                continue
            if plugin not in installed_local and plugin not in installed_em:
                continue

            # Primary signal: the field's OWN node-ID source (same decode
            # resolve_source_appliance already uses for mac_source_appliance
            # etc), but ONLY trusted when it points to a box OTHER than the
            # host's own local appliance. Confirmed live 2026-08-25 (a real
            # host): sw_ip/sw_port_desc/sw_hostname/mac are all
            # genuinely source-attributed to a different appliance (.213)
            # than the host's own (.212) -- real, precise, per-host evidence
            # a coarse "is this plugin enabled anywhere" check can't produce.
            # A same-box decode is deliberately NOT trusted the same way --
            # confirmed live this is exactly how crowdstrike goes wrong: its
            # EM-computed data gets synced into the host's local record and
            # re-stamped with the LOCAL box's own node ID, making a same-box
            # decode indistinguishable from "genuinely local" even when it
            # isn't. That's why the fallback below (live enabled-state,
            # correctly EM-only for crowdstrike) only kicks in when this
            # field-source signal isn't itself pointing elsewhere.
            field_source_appliance = resolve_source_appliance(f["source"], node_map)
            if field_source_appliance and field_source_appliance != local_target and field_source_appliance in all_targets:
                found[plugin] = [field_source_appliance]
                continue

            candidates = [t for t in all_targets if enabled_by_target.get(t, {}).get(plugin) is True]
            if not candidates:
                if plugin in installed_local:
                    candidates = [local_target]
                elif plugin in installed_em:
                    candidates = [EM_IP]
            if candidates:
                found[plugin] = sorted(set(candidates))
    return sorted(found.items())


def run_debug_cmd(plugin, level, minutes, mode, appliance):
    """
    `fstool <plugin> debug <level> <minutes>m` -- the short, general
    form, same shape for every plugin (not just sw). David's explicit
    preference: the longer `fstool tech-support debug -t X --level Y
    plugin` form also works, but it's meant for scoping debug to a
    single switch/device (typically used with sw specifically), not what
    this app's plugin-wide enable is doing. Same call shape covers both
    enable (level 4) and immediate disable (level 0, confirmed live to
    actually disable rather than just shorten the timer).
    """
    cmd = f"fstool {plugin} debug {level} {minutes}m"
    if mode == "em":
        return run(["bash", "-c", cmd], timeout=30)
    return ssh_appliance(appliance, cmd, timeout=30)


def _detect_own_ip():
    """This script always runs directly on the EM (see module docstring) -- asks the OS for its own
    primary IP rather than hardcoding one. David's ask, 2026-08-28: the "Tech-Support pick
    appliance/EM" list was showing a stale EM address after a live EM IP change -- an EM's IP can
    change over its lifetime (e.g. a deliberate role switch to a different box), so a hardcoded
    value silently goes stale whenever that happens. Same `hostname -I` approach Deploy.sh already
    uses for the same purpose. Falls back to a clearly-unset marker (never a real address, since any
    hardcoded IP here would be wrong on every deployment but the one it was copied from) only if
    that command is ever unavailable, so this can't hard-crash the whole script over a
    display/targeting detail."""
    out, err, rc = run(["hostname", "-I"], timeout=5)
    ip = out.strip().split()[0] if out.strip() else None
    return ip or "unknown-em-ip"


EM_IP = _detect_own_ip()


# ADMIN_CIDR live control -- David's ask, 2026-09-14: change the app's
# own firewall-allowed source CIDR from the GUI instead of needing a
# redeploy. FW_HOOK_NAME/HTTPS_PORT must match Deploy.sh's own values
# exactly -- this replaces the exact same fstool fw delhook/addhook pair
# Deploy.sh's own step 5 runs, so a GUI change and a redeploy always
# converge on the same live rule. State file lives next to this script
# (same convention as LOOKUP_LOG_PATH) so getadmincidr has a real answer
# immediately after either path -- Deploy.sh also writes it, so a plain
# redeploy without ever touching the GUI still leaves it accurate.
FW_HOOK_NAME = "ForeScoutTechSupportHelper"
HTTPS_PORT = 8443
ADMIN_CIDR_STATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin_cidr.state")
CIDR_RE = re.compile(rf"^{IP_RE}/(?:[0-9]|[12][0-9]|3[0-2])$")


def do_get_admin_cidr():
    try:
        with open(ADMIN_CIDR_STATE_PATH) as f:
            cidr = f.read().strip() or None
    except OSError:
        cidr = None
    print(json.dumps({"admin_cidr": cidr}))


def do_set_admin_cidr(cidr):
    if not CIDR_RE.match(cidr):
        fail(f"'{cidr}' is not a valid CIDR (expected e.g. 192.168.1.0/24 or 0.0.0.0/0)")
    run(["fstool", "fw", "delhook", FW_HOOK_NAME], timeout=15)
    out, err, rc = run(
        ["fstool", "fw", "addhook", FW_HOOK_NAME,
         f"iptables -I INPUT -s {cidr} -m tcp -p tcp --dport {HTTPS_PORT} -j ACCEPT"],
        timeout=15,
    )
    if rc != 0:
        fail(f"fstool fw addhook failed: {(err or out).strip()[:300]}")
    _, _, confirm_rc = run(["bash", "-c", f"iptables -L INPUT -n | grep -q 'dpt:{HTTPS_PORT}'"], timeout=10)
    try:
        with open(ADMIN_CIDR_STATE_PATH, "w") as f:
            f.write(cidr + "\n")
    except OSError:
        pass
    print(json.dumps({"admin_cidr": cidr, "firewall_confirmed": confirm_rc == 0}))


def resolve_target(target):
    """
    target (an IP) -> (mode, appliance) for run_debug_cmd/get_installed_plugins/etc, validating along the way
    that it's a real known target -- the EM itself, or an appliance the EM's own reg table actually knows
    about (get_node_map()) -- never an arbitrary IP. Debug is now addressed by which box to run it on
    (deduplicated across however many looked-up hosts share that box), not resolved from a single host's IP,
    so this is the authorization boundary that used to be get_assigned_to(ip)'s job. Returns (None, None) if
    target isn't recognized.
    """
    if target == EM_IP:
        return "em", None
    if target in get_node_map().values():
        return "appliance", target
    return None, None


FSTRACE_PATH = "/usr/local/forescout/etc/fstrace.properties"

# Matches a real "FSTrace.category.<name> = <level>" line, active (no
# leading '#') or disabled (leading '#', no space before "FSTrace" --
# the header's own literal documentation example line, "# FSTrace.
# category.CATEGORY_NAME = LEVEL_NAME", has a space after '#' and is
# deliberately NOT matched by this). A trailing ';' and/or trailing
# whitespace both appear inconsistently in the real file (confirmed
# live -- most lines have neither, a few have ';', one has trailing
# whitespace) -- tolerated here, normalized away on write.
TRACE_CATEGORY_LINE_RE = re.compile(r"^(#)?FSTrace\.category\.([A-Za-z0-9_]+)\s*=\s*(\w+)\s*;?\s*$")
TRACE_LEVELS = ("error", "warning", "normal", "detailed")
TRACE_CATEGORY_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,80}$")

# Wire shape for the dispatcher's "traceset" verb -- one or more comma-separated
# "<category>:on|off:<level>" triples, matching TRACE_CATEGORY_NAME_RE/TRACE_LEVELS above.
TRACE_ITEM_RE = r"[A-Za-z0-9_]{1,80}:(?:on|off):(?:error|warning|normal|detailed)"
TRACE_CHANGES_RE = rf"{TRACE_ITEM_RE}(?:,{TRACE_ITEM_RE})*"

# Captured-once per-target baseline, persisted on the EM (this script's
# own host) -- David's ask, 2026-08-26: "a button to revert to default
# which you can get from reading the current file and storing this for
# all time use." First real read for a given target captures whatever
# the file's active/disabled state is AT THAT MOMENT and treats it as
# that box's default forever after; every later read just returns the
# stored snapshot, never re-derives it -- so a later manual edit (by
# this app or anyone else) never silently redefines what "default"
# means.
TRACE_DEFAULTS_DIR = "/root/scripts/webapp-query/trace_defaults"


def _trace_defaults_path(target):
    return os.path.join(TRACE_DEFAULTS_DIR, target.replace(".", "-") + ".json")


def _ensure_trace_defaults_captured(target, categories):
    path = _trace_defaults_path(target)
    if os.path.isfile(path):
        return
    try:
        os.makedirs(TRACE_DEFAULTS_DIR, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({c["name"]: {"enabled": c["enabled"], "level": c["level"]} for c in categories}, f)
        os.replace(tmp, path)
    except OSError:
        pass  # best-effort -- a missing snapshot just means the next call tries again


def _get_trace_defaults(target):
    path = _trace_defaults_path(target)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def _fstrace_read(mode, appliance):
    cmd = f"cat {FSTRACE_PATH}"
    out, err, rc = (run(["bash", "-c", cmd], timeout=15) if mode == "em"
                     else ssh_appliance(appliance, cmd, timeout=15))
    if rc != 0:
        fail(f"could not read {FSTRACE_PATH} on this target: {(err or out).strip()}")
    return out


def get_trace_categories(mode, appliance):
    """Every FSTrace.category.<name> line in fstrace.properties, deduped by name (last one in the file
    wins, matching how Java .properties files themselves resolve a repeated key) -- {"name", "enabled",
    "level"} dicts, sorted by name. Deliberately excludes the separate FSTrace.filfer.* sub-filter
    properties (a different namespace, not a category toggle)."""
    text = _fstrace_read(mode, appliance)
    seen = {}
    for line in text.split("\n"):
        m = TRACE_CATEGORY_LINE_RE.match(line)
        if not m:
            continue
        disabled, name, level = m.group(1), m.group(2), m.group(3).lower()
        seen[name] = {"name": name, "enabled": disabled is None, "level": level}
    return sorted(seen.values(), key=lambda c: c["name"])


def do_tracelist(target):
    """Read-only -- current state of every trace category on `target`, plus that box's captured-once
    default alongside each one (capturing it now if this is genuinely the first call for this target).
    David's ask: the popup that opens after picking a box from Enhance Trace shows both."""
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    categories = get_trace_categories(mode, appliance)
    _ensure_trace_defaults_captured(target, categories)
    defaults = _get_trace_defaults(target)
    for c in categories:
        d = defaults.get(c["name"])
        c["default_enabled"] = d["enabled"] if d else c["enabled"]
        c["default_level"] = d["level"] if d else c["level"]
    print(json.dumps({"target": target, "categories": categories}))


def do_tracedefaults(target):
    """Read-only -- just the captured-once default snapshot (capturing it now if needed), no live state.
    Used by app.py's auto-revert timer to know exactly what to set things back to when it fires, without
    needing to also fetch (and discard) the current live state."""
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    categories = get_trace_categories(mode, appliance)
    _ensure_trace_defaults_captured(target, categories)
    print(json.dumps({"target": target, "defaults": _get_trace_defaults(target)}))


def do_traceset(target, changes_csv):
    """
    changes_csv: comma-separated "<category>:on|off:<level>" triples.
    Every category name is validated against this target's OWN live
    fstrace.properties BEFORE any write happens -- one bad name fails
    the whole request rather than partially applying (same defense-in-
    depth pattern as do_debugsetappliance's plugin check).

    fstrace.properties is 0444 (read-only, owned _fsservice) --
    chmod'd writable just long enough to write the new content (via
    _write_remote_file, piped through stdin, not a shell-embedded
    argument -- same reasoning as hostinfo attachment: the file is
    ~330 lines and could grow), then chmod'd back to 444 immediately
    after, matching how the file was found rather than leaving it
    permanently writable.
    """
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    items = [c.split(":") for c in changes_csv.split(",") if c]
    if not items:
        fail("no changes given")
    parsed = []
    for item in items:
        if len(item) != 3:
            fail(f"malformed change '{':'.join(item)}'")
        name, enabled_s, level = item
        if not TRACE_CATEGORY_NAME_RE.match(name):
            fail(f"'{name}' is not a valid category name")
        if enabled_s not in ("on", "off"):
            fail(f"'{enabled_s}' must be on or off")
        level = level.lower()
        if level not in TRACE_LEVELS:
            fail(f"'{level}' is not a valid level ({'/'.join(TRACE_LEVELS)})")
        parsed.append((name, enabled_s == "on", level))

    text = _fstrace_read(mode, appliance)
    lines = text.split("\n")
    line_index = {}
    for i, line in enumerate(lines):
        m = TRACE_CATEGORY_LINE_RE.match(line)
        if m:
            line_index[m.group(2)] = i

    for name, _enabled, _level in parsed:
        if name not in line_index:
            fail(f"'{name}' is not a real trace category on {target}")

    for name, enabled, level in parsed:
        prefix = "" if enabled else "#"
        lines[line_index[name]] = f"{prefix}FSTrace.category.{name} = {level}"
    new_text = "\n".join(lines)

    chmod_w_cmd = f"chmod u+w {FSTRACE_PATH}"
    chmod_restore_cmd = f"chmod 444 {FSTRACE_PATH}"
    if mode == "em":
        run(["bash", "-c", chmod_w_cmd], timeout=15)
    else:
        ssh_appliance(appliance, chmod_w_cmd, timeout=15)
    _write_remote_file(target, f"cat > {FSTRACE_PATH}", new_text, timeout=30)
    if mode == "em":
        run(["bash", "-c", chmod_restore_cmd], timeout=15)
    else:
        ssh_appliance(appliance, chmod_restore_cmd, timeout=15)

    categories = get_trace_categories(mode, appliance)
    print(json.dumps({"target": target, "categories": categories}))


def do_debugsetappliance(target, spec, case_ref=None):
    """
    Appliance-addressed debug control -- replaces the IP-addressed
    do_debugset. The UI dedupes plugin/appliance pairs across however
    many looked-up hosts are checked (e.g. two hosts on the same switch
    appliance need only one "sw" row, not two; hosts on different switch
    appliances need one row each), so debug is naturally addressed by
    which box to run it on rather than which host's IP happens to
    resolve there. Level is independently chosen per plugin; duration is
    shared across whichever plugins are checked (David's ask, one dial
    rather than N). Reused for both directions: "Start debug" sends each
    checked plugin's configured level+minutes; "Stop debug now" sends
    the same checked plugins at level=0/minutes=1 (confirmed live this
    disables immediately, not just shortens the timer).

    spec is shape-validated by the caller's regex before this is ever
    reached (safe plugin-name charset, level 0-12, minutes 1-1440), but
    that alone doesn't know which plugin names are real. This checks
    every plugin in spec against the box's actual installed plugin
    directories (get_installed_plugins) UPFRONT, before running
    anything -- one bad plugin name fails the whole request rather than
    partially executing.

    case_ref (optional, "-"/None means not given): only threaded through
    by the tech-support proceed flow (start_techsupport_run's own
    debug-enable step) -- the standalone Debug panel and scheduled-debug
    jobs call this with no case_ref, so their commands never land in
    TS_LOG_PATH. David's ask was specifically "once I hit the proceed
    button," not every debug toggle across the whole app.
    """
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    installed = get_installed_plugins(mode, appliance)
    items = [item.split(":") for item in spec.split(",")]
    for plugin, level_s, minutes_s in items:
        if plugin not in installed:
            fail(f"'{plugin}' is not an installed plugin on {target}")

    results = []
    for plugin, level_s, minutes_s in items:
        level, minutes = int(level_s), int(minutes_s)
        out, err, rc = run_debug_cmd(plugin, level, minutes, mode, appliance)
        if case_ref:
            _log_ts(case_ref, f"[{target}] fstool {plugin} debug {level} {minutes}m -> {'ok' if rc == 0 else 'FAILED'}")
        results.append({
            "plugin": plugin, "target": target, "level": level, "minutes": minutes,
            "ok": rc == 0, "output": (out + err).strip(),
        })
    print(json.dumps({"target": target, "debug_set": results}))


def get_debug_until(plugin, mode, appliance):
    """
    Read conf.debug.until (epoch seconds) from a plugin's local.properties
    on whichever box actually runs it. Returns 0 if unset/unreadable --
    treated as "no active debug window" by the caller.
    """
    # Anchored to line-start: local.properties' own header comment also
    # embeds "conf.debug.until=<epoch>" inline (e.g. "# sw configuration
    # properties (last update: conf.debug.until=... )"), so an unanchored
    # grep matches twice -- the comment AND the real property line -- and
    # multi-line output silently broke isdigit() below, a false-negative
    # that let a real tech-support build proceed while debug was still
    # active. Caught live testing this exact wrapper.
    path = f"/usr/local/forescout/plugin/{plugin}/local.properties"
    cmd = f"grep -o '^conf.debug.until=[0-9]*' {path} 2>/dev/null | tail -1 | cut -d= -f2"
    if mode == "em":
        out, err, rc = run(["bash", "-c", cmd], timeout=15)
    else:
        out, err, rc = ssh_appliance(appliance, cmd, timeout=15)
    out = out.strip()
    return int(out) if out.isdigit() else 0


CASE_REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

# No spaces (same constraint as CASE_REF_RE) -- the dispatch commands
# this travels through are space-separated positional tokens, so a
# space inside the value would break parsing; -_. cover reasonable word
# separators (e.g. "Acme-Ltd") without that risk. ts_cmd embeds this
# quoted ("-company \"{company}\"", not argv) as defense in depth, but
# the shape check is what actually rules out quote/backslash/shell-
# metacharacters. David's ask, 2026-08-26: an editable override for the
# previously-hardcoded company name.
COMPANY_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,60}$")
DEFAULT_COMPANY = "YourCompany"
COMPANY_TOKEN_RE = rf"(?:{COMPANY_NAME_RE.pattern[1:-1]}|-)"


def _write_remote_file(plugin_target, remote_write_cmd, content, timeout=30):
    """
    Runs remote_write_cmd on plugin_target (EM locally via bash -c, else
    ssh_appliance) with content piped to its stdin -- never embedded in
    the command string itself. Confirmed live this matters: a real
    host's full `fstool hostinfo` dump, first tried base64-encoded into
    an `echo ... | base64 -d` command-line argument, blew the OS's
    argument-list-length limit ("OSError: [Errno 7] Argument list too
    long") on a genuinely large dump. Piping via stdin has no such
    limit and needs no encoding, since the content never touches shell
    argument parsing -- SSH transparently forwards its own stdin to the
    remote command's stdin.
    """
    if plugin_target == EM_IP:
        return run(["bash", "-c", remote_write_cmd], timeout=timeout, input=content)
    return ssh_appliance(plugin_target, remote_write_cmd, timeout=timeout, input=content)


def _write_commands_summary(plugin_target, path, summary_text):
    """
    Writes a human-readable "here's exactly what ran" companion file next
    to the bundle it describes (same directory, <bundle-basename>-
    commands.txt) -- David's ask, so the collection process itself can be
    debugged later (e.g. "why is this plugin's data missing") without
    having to remember or reconstruct which fstool invocation actually
    produced a given file. Returns the written path, or None if the
    write itself failed (never lets a summary-write failure fail the
    build).
    """
    write_cmd = (
        f'D=$(dirname "{path}"); B=$(basename "{path}" .tgz); '
        f'cat > "$D/$B-commands.txt" && echo "$D/$B-commands.txt"'
    )
    out, err, rc = _write_remote_file(plugin_target, write_cmd, summary_text)
    written = out.strip()
    return written if rc == 0 and written else None


def _attach_hostinfo_files(plugin_target, hostinfo_by_ip):
    """
    Writes each host's own `fstool hostinfo` dump to a temp file ON THE
    TARGET BOX (piped via stdin, see _write_remote_file -- a real
    hostinfo dump can run 1000+ lines, which is exactly what broke the
    original base64-as-argument approach live), returning the list of
    remote paths to pass as repeated --attach-file arguments. Confirmed
    live fstool embeds each attached file under files/<original-path>
    inside the resulting archive, and genuinely accepts more than one
    --attach-file in a single invocation. Caller is responsible for
    cleaning these up once the build finishes (see _build_combined_bundle).
    """
    paths = []
    for ip, raw in sorted(hostinfo_by_ip.items()):
        path = f"/tmp/hostinfo-{ip.replace('.', '-')}-{int(time.time() * 1000)}-{os.urandom(2).hex()}.txt"
        _write_remote_file(plugin_target, f'cat > "{path}"', raw)
        paths.append(path)
    return paths


def _run_on_target(plugin_target, cmd, timeout=120):
    """Run a shell command on the target box -- locally on the EM, else over SSH to the appliance.
    Same EM-vs-appliance split _build_combined_bundle uses for its own fstool invocation."""
    if plugin_target == EM_IP:
        return run(["bash", "-c", cmd], timeout=timeout)
    return ssh_appliance(plugin_target, cmd, timeout=timeout)


def _attach_trace_tgz(plugin_target):
    """David's ask (2026-10-09): once the Enhanced Trace window has expired, tar this box's Trace_cu*
    logs and attach the archive to its tech-support bundle. The glob expands on the target shell; a
    box with no Trace_cu* output yields nothing to attach. Returns the remote path, or None."""
    path = f"/tmp/trace-{int(time.time() * 1000)}-{os.urandom(2).hex()}.tgz"
    cmd = (f'tar -czf "{path}" /usr/local/forescout/log/Trace_cu* 2>/dev/null; '
           f'if [ -s "{path}" ]; then echo HAVE; else rm -f "{path}"; echo EMPTY; fi')
    out, err, _rc = _run_on_target(plugin_target, cmd, timeout=180)
    return path if "HAVE" in (out + err) else None


def _attach_hostinfo_all(plugin_target):
    """David's ask (Estate 'Include all hostinfo', 2026-10-09): run `fstool hostinfo all` on the box,
    save it to a file, and attach it to the box's tech-support bundle. Can be large/slow on a busy
    appliance, hence the generous timeout. Returns the remote path, or None if it produced nothing."""
    path = f"/tmp/hostinfo-all-{int(time.time() * 1000)}-{os.urandom(2).hex()}.txt"
    cmd = (f'fstool hostinfo all > "{path}" 2>/dev/null; '
           f'if [ -s "{path}" ]; then echo HAVE; else rm -f "{path}"; echo EMPTY; fi')
    out, err, _rc = _run_on_target(plugin_target, cmd, timeout=900)
    return path if "HAVE" in (out + err) else None


def do_techsupport_log_tail():
    """
    Returns the tail of TS_LOG_PATH (capped at TS_LOG_TAIL_BYTES) --
    David's ask, 2026-08-26: a popup window polls this while a build is
    running so the actual commands (debug-enable, the fstool hostinfo/
    tech-support/--dbtable invocations, and the mkdir/scp/rm/split
    centralize steps) are visible as they run, not just after the whole
    proceed action finishes. No args -- the log is one shared file for
    the whole EM, tagged per-line with [case_ref] rather than split into
    per-case files, so a single popup naturally covers everything
    currently in flight.
    """
    if not os.path.isfile(TS_LOG_PATH):
        print(json.dumps({"log": ""}))
        return
    try:
        size = os.path.getsize(TS_LOG_PATH)
        with open(TS_LOG_PATH, "r", errors="replace") as f:
            if size > TS_LOG_TAIL_BYTES:
                f.seek(size - TS_LOG_TAIL_BYTES)
                chunk = f.read()
                # Drop the partial leading line so the tail reads cleanly
                # from a real line boundary -- but only when there's a
                # complete line left after it. If the seek point lands
                # inside the file's very last line (only possible when
                # TS_LOG_TAIL_BYTES is small relative to line length --
                # not a real concern at the real ~200KB cap, but confirmed
                # live in testing with a small cap), dropping it would
                # discard the entire tail and return nothing; fall back to
                # the raw, possibly-partial chunk instead.
                nl = chunk.find("\n")
                log = chunk[nl + 1:] if nl != -1 and nl + 1 < len(chunk) else chunk
            else:
                log = f.read()
    except OSError as e:
        fail(f"could not read {TS_LOG_PATH}: {e}")
        return
    print(json.dumps({"log": log}))


def do_techsupport_log_clear():
    """
    Truncates TS_LOG_PATH to empty -- David's ask, 2026-08-26: a Clear
    button (with a y/n confirm client-side) for each log-history
    section, this one being the only one that lives on the EM rather
    than in the app's own /data. Truncates rather than deletes so the
    file (and its permissions) stay in place for the next _log_ts call
    to append to -- no different from any other "clear this log"
    action elsewhere in the app.
    """
    if os.path.isfile(TS_LOG_PATH):
        open(TS_LOG_PATH, "w").close()
    print(json.dumps({"ok": True}))


def do_lookup_log_tail():
    """
    Returns the tail of LOOKUP_LOG_PATH (capped at LOOKUP_LOG_TAIL_BYTES) --
    David's ask, 2026-09-11: a remote-site deployment needs a way to get
    this script's own diagnostic trace of a lookup (per-target timing,
    resolved mode/appliance, hostinfo fetch rc/size, which plugin
    candidates were found or skipped and why, any unhandled exception)
    back without a live SSH session. Same shape as do_techsupport_log_tail
    (tail-with-boundary-safe-seek), separate file -- see LOOKUP_LOG_PATH.
    """
    if not os.path.isfile(LOOKUP_LOG_PATH):
        print(json.dumps({"log": ""}))
        return
    try:
        size = os.path.getsize(LOOKUP_LOG_PATH)
        with open(LOOKUP_LOG_PATH, "r", errors="replace") as f:
            if size > LOOKUP_LOG_TAIL_BYTES:
                f.seek(size - LOOKUP_LOG_TAIL_BYTES)
                chunk = f.read()
                nl = chunk.find("\n")
                log = chunk[nl + 1:] if nl != -1 and nl + 1 < len(chunk) else chunk
            else:
                log = f.read()
    except OSError as e:
        fail(f"could not read {LOOKUP_LOG_PATH}: {e}")
        return
    print(json.dumps({"log": log}))


def do_lookup_log_clear():
    """Truncates LOOKUP_LOG_PATH to empty -- same reasoning as do_techsupport_log_clear."""
    if os.path.isfile(LOOKUP_LOG_PATH):
        open(LOOKUP_LOG_PATH, "w").close()
    print(json.dumps({"ok": True}))


# Every centralized bundle (and its -commands.txt / split .part-xx
# siblings) lives under exactly this tree -- see _centralize_bundle's own
# dest_dir and _split_if_oversized's chunk naming. Bounding the download
# verb to this exact shape (case_dir/target/filename, each segment plain
# alnum/dot/dash/underscore) is what stops it being an arbitrary-file-read
# primitive off the back of a browser-supplied path.
BUNDLE_PATH_RE = re.compile(
    r"^/shared/shared/case/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$"
)


def _is_safe_bundle_path(path):
    if not BUNDLE_PATH_RE.match(path or ""):
        return False
    return not any(seg in (".", "..") for seg in path.split("/"))


def do_techsupport_download(path):
    """
    Streams a previously-built, already-centralized bundle (or a
    -commands.txt / split .part-xx sibling) straight to stdout as raw
    bytes -- David's ask, 2026-08-27: download the built bundles via the
    web app's own HTTP session instead of an admin having to scp them off
    the EM by hand. Deliberately NOT JSON like every other verb here (a
    multi-hundred-MB bundle base64'd into a JSON string would be a
    memory/bandwidth disaster on both ends) -- app.py's own
    download_techsupport_bundle() knows to expect this verb's raw-bytes
    response instead of parsing it as JSON, gated on the "BEGIN-BINARY"
    marker line below so a rejected/missing path still reports a normal
    JSON error rather than silently returning zero bytes.
    """
    if not _is_safe_bundle_path(path) or not os.path.isfile(path):
        print(json.dumps({"error": f"'{path}' is not a known, existing tech-support bundle file."}))
        return
    sys.stdout.write("BEGIN-BINARY\n")
    sys.stdout.flush()
    with open(path, "rb") as f:
        shutil.copyfileobj(f, sys.stdout.buffer)
    sys.stdout.buffer.flush()


def do_techsupport_cleanup(path):
    """
    Deletes a single centralized bundle/chunk/-commands.txt file --
    David's ask, 2026-08-27: a Clean up button right next to each
    Download link, so a bundle already retrieved (or no longer needed)
    doesn't have to be rm'd off the EM by hand. Same path whitelist as
    do_techsupport_download -- this is a delete primitive, so it gets at
    least as much scrutiny, not less. Deleting an already-gone file is
    reported ok (matches the button's own "already cleaned up" case
    rather than surfacing a confusing error for something that's already
    achieved the user's actual intent).
    """
    if not _is_safe_bundle_path(path):
        print(json.dumps({"error": f"'{path}' is not a known tech-support bundle path."}))
        return
    if os.path.isfile(path):
        os.remove(path)
    print(json.dumps({"ok": True}))


# ---------------------------------------------------------------------
# Upload & Review Bundle tab -- David's ask: review a tech-support
# bundle that wasn't built by this app at all (e.g. one a customer sent
# in), not just one already sitting in this EM's own /shared/shared/case
# tree. Uploaded bundles land in their own fixed directory, kept
# entirely separate from the real centralized-bundle tree above -- same
# reasoning as every other path whitelist here, a narrow fixed shape is
# what keeps this from being an arbitrary-file-write primitive.
# ---------------------------------------------------------------------
# /tmp, not a directory under this wrapper's own scripts/ tree -- an
# uploaded bundle is transient scratch data (same reasoning as
# analyze's own /tmp/hat-unpack.XXXXXX extraction dirs), never meant to
# persist across a reboot or accumulate on this EM long-term.
UPLOAD_DIR = "/tmp/hat-uploads"
UPLOAD_FILENAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,120}\.(?:tgz|tar\.gz)$")
UPLOAD_PATH_RE = re.compile(rf"^{re.escape(UPLOAD_DIR)}/{UPLOAD_FILENAME_RE.pattern[1:-1]}$")

# A third accepted source: real customer bundles staged by hand directly
# on this EM (an established support workflow -- scp'd or copied in for
# offline/deep-dive analysis, not built or uploaded through this app at
# all). Named for this site's own convention, not hardcoded to any one
# customer's data inside it -- a fixed directory is what keeps this from
# being a general arbitrary-file-read primitive off the back of a
# crafted "path" form value, same reasoning as every whitelist here.
MANUAL_STAGING_DIR = "/root/scripts/staged-bundles"
MANUAL_STAGING_PATH_RE = re.compile(rf"^{re.escape(MANUAL_STAGING_DIR)}/{UPLOAD_FILENAME_RE.pattern[1:-1]}$")


def _is_safe_analyze_bundle_path(path):
    """analyzeadm accepts a bundle from any of three sources -- a real centralized tech-support bundle, one
    uploaded through the Upload & Review Bundle tab, or one staged by hand in MANUAL_STAGING_DIR -- unlike
    do_techsupport_download/_cleanup, which stay scoped to the centralized tree only (a bundle from either
    of the other two sources was never built or reviewed there)."""
    return (
        bool(BUNDLE_PATH_RE.match(path or ""))
        or bool(UPLOAD_PATH_RE.match(path or ""))
        or bool(MANUAL_STAGING_PATH_RE.match(path or ""))
    )


def do_bundle_upload(filename):
    """
    Reads a bundle's raw bytes off stdin (the caller already validated
    filename against UPLOAD_FILENAME_RE before this is ever reached --
    re-checked here regardless, same defense-in-depth pattern as every
    other verb) and writes it to UPLOAD_DIR, creating that directory on
    first use. No size cap here -- forescout_client.py's own upload_bundle
    already bounds it client-side before spending the transfer.
    """
    if not UPLOAD_FILENAME_RE.match(filename or ""):
        fail(f"'{filename}' is not a valid bundle filename.")
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    path = os.path.join(UPLOAD_DIR, filename)
    # Copied through in 1MB pieces, never held whole -- several 800MB
    # bundles can now be uploaded back to back for a correlate run, and
    # this EM has already fallen over once from memory pressure. Written
    # to a .part name first so a half-finished upload is never mistaken
    # for a bundle by bundleuploadlist/bundlecorrelate.
    size = 0
    part = path + ".part"
    with open(part, "wb") as f:
        while True:
            block = sys.stdin.buffer.read(1024 * 1024)
            if not block:
                break
            f.write(block)
            size += len(block)
    if size == 0:
        os.remove(part)
        fail("No data received for the upload.")
    os.replace(part, path)
    print(json.dumps({"path": path, "size": size}))


def do_bundle_upload_list():
    """Every bundle currently sitting in UPLOAD_DIR -- the Upload & Review tab lists these so bundles
    uploaded earlier (or in another browser session) can still be picked for a correlate run."""
    bundles = []
    if os.path.isdir(UPLOAD_DIR):
        for name in sorted(os.listdir(UPLOAD_DIR)):
            path = os.path.join(UPLOAD_DIR, name)
            if UPLOAD_PATH_RE.match(path) and os.path.isfile(path):
                st = os.stat(path)
                bundles.append({"path": path, "name": name, "size": st.st_size, "mtime": int(st.st_mtime)})
    print(json.dumps({"bundles": bundles}))


def do_bundle_upload_cleanup(path):
    """Deletes a single uploaded bundle -- same reasoning as do_techsupport_cleanup, scoped to UPLOAD_DIR
    only via UPLOAD_PATH_RE, not the centralized bundle tree."""
    if not UPLOAD_PATH_RE.match(path or ""):
        print(json.dumps({"error": f"'{path}' is not a known uploaded bundle path."}))
        return
    if os.path.isfile(path):
        os.remove(path)
    print(json.dumps({"ok": True}))


# A bundle split into parts (`split -b 1G`, 7-Zip's .001/.002, ...) is sent
# one part per call and appended, in order, onto a single growing file, so the
# EM never holds the parts AND the joined copy at once -- disk use peaks at the
# bundle's own size. David's ask 2026-09-23: customers send big bundles split
# (the first real one was a 3.1 GB appliance bundle in three 1 GB parts, over
# the 2 GB single-upload cap). The browser works out the order; this side
# enforces it through a small state file, so a part sent twice, skipped or out
# of order is refused rather than silently producing a scrambled archive.
MAX_BUNDLE_PARTS = 64
# Free space kept back on the uploads filesystem after a part lands -- the EM's
# own root filesystem is where /tmp lives.
PART_DISK_MARGIN_BYTES = 1024 * 1024 * 1024


def _joining_paths(filename):
    path = os.path.join(UPLOAD_DIR, filename)
    return path + ".joining", path + ".joining.state"


def _read_join_state(state_path):
    try:
        with open(state_path) as f:
            state = json.load(f)
        return int(state["next"]), int(state["count"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def do_bundle_part_append(filename, index, count, size):
    """
    Appends one part of a split bundle, read off stdin, to
    UPLOAD_DIR/<filename>.joining. index is 0-based; part 0 starts a fresh
    join (any earlier half-finished one for the same name is discarded).
    size is the part's byte count as the browser saw it -- anything else
    arriving (a dropped connection, say) is cut back off and refused, so the
    joined file only ever holds whole parts.
    """
    if not UPLOAD_FILENAME_RE.match(filename or ""):
        fail(f"'{filename}' is not a valid bundle filename.")
    if not 2 <= count <= MAX_BUNDLE_PARTS:
        fail(f"A split bundle must have 2 to {MAX_BUNDLE_PARTS} parts.")
    if not 0 <= index < count:
        fail(f"Part {index + 1} is outside 1-{count}.")
    if size <= 0:
        fail("Empty part.")
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    joining, state_path = _joining_paths(filename)
    if index == 0:
        for stale in (joining, state_path):
            if os.path.exists(stale):
                os.remove(stale)
        open(joining, "wb").close()
    else:
        state = _read_join_state(state_path)
        if state is None or not os.path.isfile(joining):
            fail(f"Part {index + 1} of {filename} arrived with no join in progress -- start again from part 1.")
        expected, known_count = state
        if known_count != count:
            fail(f"{filename} was started as {known_count} parts, not {count}.")
        if index != expected:
            fail(f"{filename}: expected part {expected + 1}, got part {index + 1}.")
    if shutil.disk_usage(UPLOAD_DIR).free < size + PART_DISK_MARGIN_BYTES:
        fail(f"Not enough free disk on the EM for part {index + 1} of {filename} "
             f"({size // (1024 * 1024)}MB plus {PART_DISK_MARGIN_BYTES // (1024 * 1024)}MB headroom).")
    start = os.path.getsize(joining)
    received = 0
    try:
        with open(joining, "ab") as f:
            while True:
                block = sys.stdin.buffer.read(1024 * 1024)
                if not block:
                    break
                received += len(block)
                if received > size:
                    break
                f.write(block)
    except OSError as e:
        with open(joining, "r+b") as f:
            f.truncate(start)
        fail(f"Writing part {index + 1} of {filename} failed: {e}")
    if received != size:
        with open(joining, "r+b") as f:
            f.truncate(start)
        fail(f"Part {index + 1} of {filename}: expected {size} bytes, received {received} -- not added.")
    with open(state_path, "w") as f:
        json.dump({"next": index + 1, "count": count}, f)
    print(json.dumps({"part": index + 1, "count": count, "size": os.path.getsize(joining)}))


def do_bundle_part_finish(filename, count):
    """Every part is in: checks the count and that the joined file starts like a gzip archive,
    then renames it into place as UPLOAD_DIR/<filename>, where it lists and analyses like any
    other uploaded bundle."""
    if not UPLOAD_FILENAME_RE.match(filename or ""):
        fail(f"'{filename}' is not a valid bundle filename.")
    joining, state_path = _joining_paths(filename)
    state = _read_join_state(state_path)
    if state is None or not os.path.isfile(joining):
        fail(f"No join in progress for {filename}.")
    received, known_count = state
    if known_count != count or received != count:
        fail(f"{filename}: {received} of {known_count} parts received, cannot finish.")
    with open(joining, "rb") as f:
        magic = f.read(2)
    if magic != b"\x1f\x8b":
        os.remove(joining)
        os.remove(state_path)
        fail(f"The joined {filename} does not start like a .tgz (gzip) archive -- "
             "check part 1 is really the first part. Nothing was kept.")
    path = os.path.join(UPLOAD_DIR, filename)
    os.replace(joining, path)
    os.remove(state_path)
    print(json.dumps({"path": path, "size": os.path.getsize(path)}))


def do_bundle_part_abort(filename):
    """Throws away a half-finished join -- the browser calls this when any part fails."""
    if not UPLOAD_FILENAME_RE.match(filename or ""):
        fail(f"'{filename}' is not a valid bundle filename.")
    for stale in _joining_paths(filename):
        if os.path.exists(stale):
            os.remove(stale)
    print(json.dumps({"ok": True}))


def _case_dir_name(case_ref):
    """Timestamped fallback when no case reference was given, so ad-hoc builds still land somewhere distinct
    rather than colliding in one shared "adhoc" folder."""
    return case_ref or f"adhoc-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}"


def _centralize_command_lines(plugin_target, bundle_path, commands_log_path, case_dir):
    """
    The exact sequence of commands _centralize_bundle runs to move a
    finished bundle (+ its commands-log companion) onto the EM's shared
    case storage -- pulled out as its own pure, no-side-effects function
    so EVERY preview (do_techsupport_preview, do_techsupport_em_preview)
    shows precisely this, never a hand-approximated version that can
    drift out of sync with what actually executes. David caught exactly
    this kind of drift live (2026-08-25): the EM preview's hand-written
    text showed one combined "mv a b dest/" line and no mkdir -p, but
    the real code always runs mkdir -p first, then a SEPARATE mv (or
    scp) per file -- confirmed this same drift existed in the host-based
    preview too, not just the EM one. bundle_path/commands_log_path can
    be real paths (the actual execution) or placeholders like
    "<bundle>.tgz" (a preview, before the real filename exists).
    case_dir: already resolved via _case_dir_name by the caller ONCE --
    not recomputed here, since _case_dir_name's timestamp fallback (no
    case_ref given) would otherwise risk producing a different value on
    a second call than whatever the caller already displayed/used.
    Returns (commands, dest_dir).
    """
    dest_dir = f"/shared/shared/case/{case_dir}/{plugin_target}"
    files = [f for f in (bundle_path, commands_log_path) if f]
    # Explicitly labeled "on the EM" -- this always runs there regardless
    # of which box built the bundle (via run(), never ssh_appliance()),
    # but sitting next to scp/ssh lines that clearly show a cross-box hop
    # made it easy to misread as running wherever the bundle itself was
    # built. Nothing under /shared/shared is ever created on an
    # appliance -- confirmed directly in the code, not just by this label.
    commands = [f'mkdir -p "{dest_dir}"  # on the EM']
    if plugin_target == EM_IP:
        for f in files:
            commands.append(f'mv "{f}" "{dest_dir}/"')
    else:
        for f in files:
            commands.append(f"scp {plugin_target}:{f} em:{dest_dir}/")
        commands.append(f"ssh {plugin_target} rm " + " ".join(f'"{f}"' for f in files))
    return commands, dest_dir


def _centralize_bundle(plugin_target, path, commands_log, case_ref, case_dir=None):
    """
    Moves the finished bundle (and its commands-log companion, if any)
    off whichever box built it and onto the EM's own /shared/shared
    mount, under /shared/shared/case/<case_ref-or-adhoc-timestamp>/
    <target>/ -- David's ask, one place to retrieve every bundle for a
    case regardless of which box(es) actually built them, rather than
    SSHing into each appliance separately. Confirmed live /shared/shared
    is the genuinely read-write mount on this EM (/shared/log and
    /shared/oslog are read-only bind-mounts of the same underlying
    filesystem -- "/shared/shared" is not a typo). If the bundle already
    lives on the EM this is a plain local move; otherwise the EM pulls
    it via scp (the same pre-shared root trust ssh_appliance already
    relies on -- confirmed live scp works identically) and deletes the
    source copy off the appliance afterward. Returns (new_path, new_
    commands_log, executed_commands) -- paths fall back to the originals
    if the move itself didn't actually land, confirmed by checking the
    destination file exists rather than trusting a zero exit code alone,
    so a centralization hiccup never hides an otherwise-successful build.

    case_dir: pre-resolved case directory name, when the caller already
    computed one (do_techsupport_collect, for its multi-target
    concurrent build -- see the concurrency comment there). Without
    this, each target's own call here would independently fall back to
    _case_dir_name(case_ref)'s adhoc-<timestamp> naming when case_ref is
    empty -- fine for a single sequential bundle, but confirmed live to
    genuinely scatter concurrent targets across DIFFERENT adhoc-<HHMMSS>
    folders (each thread's own call landing a few seconds apart), when
    they're really all part of the same one Proceed action and belong
    in the same case folder.

    The actual mkdir/mv/scp/rm executed below always matches
    _centralize_command_lines' returned command list exactly (each real
    call corresponds 1:1 to one of those display strings, in the same
    order) -- kept manually in sync rather than parsed back out of the
    strings, since the real calls need proper argv lists (ssh options,
    etc) that the simplified display strings deliberately omit for
    readability, same convention already used throughout this app (e.g.
    the debug-enable preview line doesn't show the ssh wrapper either).
    """
    if not path:
        return path, commands_log, []

    commands, dest_dir = _centralize_command_lines(
        plugin_target, path, commands_log, case_dir or _case_dir_name(case_ref)
    )
    files = [f for f in (path, commands_log) if f]

    run(["bash", "-c", commands[0]], timeout=15)  # mkdir -p
    if plugin_target == EM_IP:
        for f in files:
            run(["bash", "-c", f'mv "{f}" "{dest_dir}/"'], timeout=30)
    else:
        resolved_target = _resolve_target_host(plugin_target)
        for f in files:
            run(["scp", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                 "-o", "ConnectTimeout=10", f"root@{resolved_target}:{f}", f"{dest_dir}/"], timeout=60)
        ssh_appliance(plugin_target, "rm -f " + " ".join(f'"{f}"' for f in files), timeout=15)

    new_path = f"{dest_dir}/{os.path.basename(path)}"
    new_commands_log = f"{dest_dir}/{os.path.basename(commands_log)}" if commands_log else None
    check_out, _, check_rc = run(["bash", "-c", f'test -f "{new_path}" && echo ok'], timeout=15)
    if check_rc != 0 or "ok" not in check_out:
        return path, commands_log, commands
    return new_path, new_commands_log, commands


# David's ask, 2026-08-27: was hardcoded at 480s, independent of whatever
# timeout app.py's own collect_techsupport/build_techsupport_em callers
# used -- confirmed live on a still-settling appliance (fresh off a
# disconnect/reconnect) that `fstool tech-support` can genuinely run well
# past 8 minutes and still succeed; when it did, the bundle it produced
# was orphaned in /tmp on that box forever, since this SSH call had
# already given up and moved on. app.py's own outer SSH-response timeout
# is 3600s (see collect_techsupport/build_techsupport_em call sites) --
# staying comfortably under that (rather than matching it exactly) still
# leaves headroom for centralizing + splitting afterward.
TECH_SUPPORT_BUILD_TIMEOUT = 3300  # 55 minutes

SPLIT_THRESHOLD_BYTES = int(1.5 * 1024 * 1024 * 1024)  # 1.5GB
SPLIT_CHUNK_SIZE = "500M"


def _split_if_oversized(path):
    """
    David's ask: no centralized .tgz should be left larger than 1.5GB --
    split it into 500MB chunks (GNU split, binary M suffix) if it is.
    Always runs on the EM via run() (never ssh_appliance) -- David's
    "final step on the EM," since by the time this is called the bundle
    is already centralized onto /shared/shared. Checks the REAL file
    size via `stat -c%s` rather than trusting fstool's own reported
    "Size:" string (an approximate display value like "1.2 GB", not
    exact bytes -- not reliable enough to gate a real split decision on).
    The original un-split file is only removed once the chunks are
    confirmed to actually exist -- splitting is meant to REPLACE the
    oversized file, not risk losing it if the split itself failed.

    Returns (path, chunk_paths, executed_commands): if no split was
    needed, path is unchanged and chunk_paths is empty; if a split
    happened, path is None (nothing single left to point at) and
    chunk_paths holds every part, sorted.
    """
    if not path:
        return path, [], []
    size_out, _, size_rc = run(["bash", "-c", f'stat -c%s "{path}" 2>/dev/null'], timeout=15)
    try:
        size_bytes = int(size_out.strip())
    except ValueError:
        return path, [], []
    if size_rc != 0 or size_bytes <= SPLIT_THRESHOLD_BYTES:
        return path, [], []

    prefix = f"{path}.part-"
    split_cmd = f'split -b {SPLIT_CHUNK_SIZE} "{path}" "{prefix}"'
    executed = [split_cmd]
    run(["bash", "-c", split_cmd], timeout=180)

    list_out, _, _ = run(["bash", "-c", f'ls -1 "{prefix}"* 2>/dev/null'], timeout=15)
    chunk_paths = sorted(p for p in list_out.splitlines() if p.strip())
    if not chunk_paths:
        return path, [], executed  # split produced nothing -- leave the original alone, don't risk deleting it

    rm_cmd = f'rm -f "{path}"'
    executed.append(rm_cmd)
    run(["bash", "-c", rm_cmd], timeout=15)
    return None, chunk_paths, executed


_SAFE_COMPANY_RE = re.compile(r"^[A-Za-z0-9._-]{1,60}$")


def _locate_packed_bundle(plugin_target, company, since_epoch):
    """
    Find the tech-support archive `fstool --pack` actually wrote, for the case
    where the command didn't print its usual File:/Size: summary. fstool emits
    that summary only at the very END -- after the optional --send upload AND
    the Snapshot Server transfer. If that external transfer stalls/fails (egress
    to snapshot.forescout.com blocked -- observed live on a real case, 2026-10-02), fstool
    exits before printing File:/Size:, so _build_combined_bundle's parse comes up
    empty and would otherwise discard a perfectly good local bundle. The archive
    is <company>-v<ver>-<em|appliance>-<ts>.tgz in /tmp on whichever box built
    it; return the newest one created during this build ({"path","size"}) or
    None. Read-only (find + du), run locally on the EM or over the existing
    appliance SSH trust -- never fires --send itself.
    """
    if not _SAFE_COMPANY_RE.match(company or ""):
        return None
    since = max(0, int(since_epoch) - 5)
    cmd = (
        "p=$(find /tmp -maxdepth 1 -type f -name '" + company + "-*.tgz' "
        "-newermt '@" + str(since) + "' -printf '%T@ %p\\n' 2>/dev/null "
        "| sort -rn | head -1 | sed 's/^[^ ]* //'); "
        "[ -n \"$p\" ] && printf '%s\\t%s\\n' \"$p\" \"$(du -h \"$p\" 2>/dev/null | cut -f1)\""
    )
    if plugin_target == EM_IP:
        out, _err, _rc = run(["bash", "-c", cmd], timeout=30)
    else:
        out, _err, _rc = ssh_appliance(plugin_target, cmd, timeout=30)
    lines = (out or "").strip().splitlines()
    if not lines:
        return None
    parts = lines[0].split("\t")
    if not parts[0]:
        return None
    return {"path": parts[0], "size": (parts[1] if len(parts) > 1 and parts[1] else None)}


def _build_combined_bundle(
    plugins, plugin_target, comment, case_ref, time_args, hostinfo_by_ip=None, databases=None, company=None,
    case_dir=None, send=False, attach_trace_tgz=False, attach_hostinfo_all=False,
):
    """
    Runs ONE `fstool tech-support [-p <plugin>]... [--attach-file <f>]...
    [--dbtable <table>]... --pack` invocation on its own target box (EM
    or a specific appliance) -- confirmed live fstool genuinely supports
    repeating -p (multiple plugins in one snapshot, e.g. "-p sw -p va"),
    --attach-file (multiple files embedded in one archive, each under
    files/<original-path>), and --dbtable (documented under `fstool help
    tech-support`'s "Miscellaneous options"), so every plugin relevant to
    this target, every involved host's own hostinfo dump, and every
    requested table all land in a single bundle rather than one bundle
    per plugin -- David's explicit ask, so only one bundle needs building
    per appliance even when several hosts, plugins, or tables are
    involved. Tables come from get_databases (fstool's own `db
    diskspace` -- David's final word, 2026-08-26, after this went
    through a table-vs-whole-database detour the same day: it's tables,
    same as --dbtable always addressed, just fstool's own curated,
    size-ranked significant ones rather than every table in the schema).

    Writes a companion *-commands.txt summary next to the bundle (see
    _write_commands_summary) recording the exact command(s) run and the
    tool's own output, for debugging the collection process itself
    later, then centralizes both files onto the EM's shared case storage
    (see _centralize_bundle) rather than leaving them on whichever box
    happened to build them.

    plugins=[] (or None) omits -p entirely (fstool's own default category
    set) -- used for a general EM-wide bundle, where there's no host to
    derive a relevant-plugin list from in the first place (see
    do_techsupport_em). hostinfo_by_ip={} (or None) omits the hostinfo
    --attach-file entirely. databases=[] (or None) omits --dbtable
    entirely -- re-validated here against this target's OWN live `db
    diskspace` list (get_databases) before use, not just trusted from
    the caller, since which tables are significant enough to appear is
    genuinely per-box and a name valid elsewhere would otherwise fail
    this specific build outright. company: fstool's own -company value,
    David's ask 2026-08-26 -- an editable override for what used to be a
    hardcoded company name; defaults to DEFAULT_COMPANY when not given.
    send: fstool's own --send flag, David's ask 2026-08-26 -- "Send
    support bundle directly to Forescout." Confirmed live via `fstool
    help tech-support`: --send and --pack are both listed together
    under "Non interactive related options", not documented as mutually
    exclusive, so this ADDS --send alongside the existing --pack rather
    than replacing it -- --pack is what makes fstool actually produce
    the local archive this app's own File:/Size: parsing, centralize,
    and split logic all depend on; if --send alone dropped that, every
    downstream step here would break. This combined-flag behavior has
    NOT been live-fired (unlike everything else in this app, this one
    real-transmits data to Forescout's own external support servers,
    so it needs David's own explicit test, not an assistant-triggered
    one) -- confirm this actually behaves as expected before relying on
    it for a real case.
    """
    plugins = plugins or []
    hostinfo_by_ip = hostinfo_by_ip or {}
    company = company or DEFAULT_COMPANY
    # This function is only ever reached from real execution (never
    # preview), so TS_LOG_PATH logging below is unconditional -- gating
    # it on `if case_ref:` (an earlier cut of this) meant a genuine
    # Proceed run with no case reference typed produced ZERO new log
    # lines, leaving the popup showing whatever was last logged by an
    # unrelated earlier run and making a live build look like it had
    # already finished. log_tag is display-only (defaults to "adhoc"
    # when no case_ref was given) -- case_ref itself is left untouched
    # for everything else this function uses it for (the case
    # directory _centralize_bundle moves the bundle into, via its own
    # separate _case_dir_name timestamp fallback, and the "Case
    # reference: ..." line in the commands_log summary).
    log_tag = case_ref or "adhoc"
    db_mode = "em" if plugin_target == EM_IP else "appliance"
    db_appliance = None if plugin_target == EM_IP else plugin_target
    valid_table_names = {t["name"] for t in get_databases(db_mode, db_appliance)}
    databases = sorted(d for d in (databases or []) if d in valid_table_names)
    started_epoch = int(time.time())
    started_display = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

    attach_paths = _attach_hostinfo_files(plugin_target, hostinfo_by_ip)
    # David 2026-10-09: Enhanced Trace archive (Trace_cu*, after its window) and/or the full
    # `fstool hostinfo all` dump, attached into this box's bundle the same way as per-host hostinfo.
    if attach_trace_tgz:
        _tp = _attach_trace_tgz(plugin_target)
        if _tp:
            attach_paths.append(_tp)
    if attach_hostinfo_all:
        _hp = _attach_hostinfo_all(plugin_target)
        if _hp:
            attach_paths.append(_hp)
    plugin_flags = "".join(f"-p {p} " for p in plugins)
    attach_flags = "".join(f'--attach-file "{p}" ' for p in attach_paths)
    dbtable_flags = "".join(f"--dbtable {t} " for t in databases)
    send_flag = "--send " if send else ""
    ts_cmd = (
        f'fstool tech-support {plugin_flags}{attach_flags}{dbtable_flags}'
        f'--comment "{comment}" --pack {send_flag}--company "{company}" {time_args}'
    )
    _log_ts(log_tag, f"[{plugin_target}] {ts_cmd}")
    if plugin_target == EM_IP:
        out, err, rc = run(["bash", "-c", ts_cmd], timeout=TECH_SUPPORT_BUILD_TIMEOUT)
    else:
        out, err, rc = ssh_appliance(plugin_target, ts_cmd, timeout=TECH_SUPPORT_BUILD_TIMEOUT)
    text = out + err
    finished_display = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    m = re.search(r"File:\s*(\S+)", text)
    m_size = re.search(r"Size:\s*([0-9.]+\s*\w+)", text)
    path = m.group(1) if m else None
    size_text = m_size.group(1) if m_size else None

    # --send: the optional Forescout upload + Snapshot Server transfer run AFTER
    # the archive is packed, and fstool prints its File:/Size: summary only at
    # the very END. In an egress-restricted network that trailing transfer can
    # stall/fail (observed live on a real case, 2026-10-02: the snapshot transfer to
    # snapshot.forescout.com hung), so fstool exits before printing File:/Size:
    # and this parse comes up empty -- even though --pack already wrote a
    # perfectly good .tgz. Don't discard it: locate the packed archive on disk
    # and keep it. The external transfer result is reported separately
    # (send_status) and never fails the local build on its own.
    send_status = None
    if send:
        send_status = "sent" if "successfully sent to ForeScout support" in text else "not_completed"
        if path is None:
            located = _locate_packed_bundle(plugin_target, company, started_epoch)
            if located:
                path, size_text = located["path"], located.get("size")
    # Success determination.
    #   --send build: ok if Forescout confirms "sent" (a successful send uploads
    #     the archive and removes the local .tgz without printing File:/Size:, so
    #     `path` legitimately comes up None -- that must NOT read as a failure,
    #     David 2026-10-09 "failed to upload log" false alarm), OR if a local
    #     archive still exists (the stalled-transfer case the v1.15.1 fix kept).
    #   non-send build: strict rc==0 + a File: line.
    built = (bool(path) or send_status == "sent") if send else (rc == 0 and bool(m))
    _log_ts(
        log_tag,
        f"[{plugin_target}] -> {'ok' if built else 'FAILED'}"
        + (f", file={path}, size={size_text}" if path and size_text else (f", file={path}" if path else ""))
        + (f" [Forescout send: {send_status}]" if send_status else ""),
    )

    # Best-effort cleanup of the temp hostinfo files regardless of the
    # build's own outcome -- they're only ever needed as --attach-file
    # source paths for the one invocation above, already embedded inside
    # the resulting archive by the time this runs. --dbtable tables need
    # no such cleanup -- fstool reads them directly out of the database
    # itself, nothing temporary is written for them.
    if attach_paths:
        cleanup_cmd = "rm -f " + " ".join(f'"{p}"' for p in attach_paths)
        if plugin_target == EM_IP:
            run(["bash", "-c", cleanup_cmd], timeout=15)
        else:
            ssh_appliance(plugin_target, cleanup_cmd, timeout=15)

    commands_log = None
    if path:
        summary_lines = [
            "Tech-support bundle build log -- generated by the forescout-lookup webapp",
            f"Plugins: {', '.join(plugins) or '(general -- fstool default category set)'}",
            f"Hosts attached: {', '.join(sorted(hostinfo_by_ip.keys())) or '(none)'}",
            f"Tables attached (--dbtable): {', '.join(databases) or '(none)'}",
            f"Target box: {plugin_target}",
            f"Case reference: {case_ref or '(none)'}",
            f"Started:  {started_display}",
            f"Finished: {finished_display}",
            "",
        ] + (
            ["Hostinfo fetched fresh on this target box (run before the command below):"]
            + [f"  fstool hostinfo {ip}" for ip in sorted(hostinfo_by_ip.keys())]
            + [""]
            if hostinfo_by_ip else []
        ) + [
            "Collection command (run on the target box above):",
            f"  {ts_cmd}",
            "",
            f"Result: {'ok' if built else 'FAILED'}",
            f"File: {path or '(not reported)'}",
            f"Size: {size_text or '(not reported)'}",
        ] + ([f"Forescout send (--send): {send_status}"] if send_status else []) + [
            "",
            "--- Full tool output ---",
            text,
        ]
        commands_log = _write_commands_summary(plugin_target, path, "\n".join(summary_lines))

    centralize_commands = []
    if path:
        path, commands_log, centralize_commands = _centralize_bundle(
            plugin_target, path, commands_log, case_ref, case_dir=case_dir
        )
        for c in centralize_commands:
            _log_ts(log_tag, c)

    # Final step, always on the EM -- David's ask, no centralized bundle
    # should be left over 1.5GB. Only meaningful once the bundle is
    # actually centralized (splitting it on whichever box built it,
    # before the move, would just mean scp-ing N files instead of 1 for
    # no benefit -- the size limit is about what's left sitting in
    # /shared/shared, not about the transfer itself).
    chunk_paths = []
    if path:
        path, chunk_paths, split_commands = _split_if_oversized(path)
        centralize_commands.extend(split_commands)
        for c in split_commands:
            _log_ts(log_tag, c)

    return {
        "plugins": plugins or ["general"], "target": plugin_target,
        "hosts": sorted(hostinfo_by_ip.keys()), "databases": databases,
        "ok": built, "path": path,
        "chunks": chunk_paths,
        "size": size_text,
        "send_status": send_status,
        "commands_log": commands_log,
        "centralize_commands": centralize_commands,
        "output_tail": text[-500:],
    }


def _group_plugins_by_target(ips_csv, selected_plugins=None, case_ref=None):
    """
    Shared by do_techsupport_preview and do_techsupport_collect --
    fetches each host's own hostinfo and merges every relevant (plugin,
    target) pair (see detect_plugins) into a per-target union across all
    given hosts, so two hosts sharing an appliance (or one host needing
    several plugins on the same box) collapse into one bundle for it.
    Read-only (no side effects besides the hostinfo fetch itself), so
    it's safe to call once for the preview and again, independently,
    when the user actually proceeds -- hostinfo could in principle
    differ slightly between the two calls; accepted as a simplification
    rather than trying to pin state between them.

    selected_plugins: optional {target: set(plugin)} restricting the
    detected set to only what's explicitly checked in the UI -- David's
    ask, plugin inclusion should default to nothing auto-selected rather
    than everything a host happens to touch (same reasoning as the old
    Debug panel's default-unchecked rows: "not all cases it will be
    necessary to set debug on for all plugins... therefore their log
    data will not need to be included in the tech-support bundles").
    Only ever narrows the real, detected set via intersection -- never
    injects a plugin that wasn't genuinely found on that host, so this
    parameter can't be used to smuggle in an arbitrary plugin name. A
    target left with zero plugins after filtering is dropped entirely --
    UNLESS it's some host's own managing appliance (see below), which
    always survives regardless of plugin selection.

    Each host's own hostinfo dump is attached to the bundle on that
    host's own managing appliance (or the EM if managed centrally),
    never to a target its plugins merely fan out to (e.g. crowdstrike
    resolving to the EM, or the switch plugin resolving to whichever
    appliance manages the switch a host connects through) -- confirmed
    with David: those aren't where the host itself lives, so attaching
    its hostinfo there would misrepresent the data's source.

    A bundle on a host's own managing appliance is now ALWAYS built,
    carrying its hostinfo, regardless of whether any selected plugin
    happens to resolve there too (reversed 2026-08-26 -- David's earlier
    call was the opposite, "only if a selected plugin lands there," but
    a real case -- a host whose own appliance had no
    checked plugin landing there since crowdstrike/sw both resolved
    elsewhere -- showed that left the host's own hostinfo with nowhere
    to go at all. Confirmed with David this is the standing rule now: an
    otherwise-empty own-appliance bundle (no -p, fstool's own default
    category set, same shape as the EM's general bundle) is exactly
    what's wanted, not a corner case to avoid).
    """
    ips = [ip.strip() for ip in ips_csv.split(",") if ip.strip()]
    plugins_by_target = {}
    hostinfo_by_target = {}
    verdict_by_ip = {}
    unresolved = []
    own_targets = set()
    for ip in ips:
        mode, appliance = get_assigned_to(ip)
        if mode is None:
            unresolved.append(ip)
            continue
        raw, err, rc = (run(["fstool", "hostinfo", ip], timeout=30) if mode == "em"
                         else ssh_appliance(appliance, f"fstool hostinfo {ip}", timeout=30))
        if case_ref:
            _log_ts(case_ref, f"[{EM_IP if mode == 'em' else appliance}] fstool hostinfo {ip}")
        fields = parse_hostinfo_lines(raw)
        verdict_by_ip[ip] = classify_wired_wireless(fields)
        # Hostinfo belongs with the bundle on the host's OWN managing
        # appliance -- attaching it to every fanned-out plugin target
        # (e.g. a plugin that only exists on the EM, or on the appliance
        # managing the switch a host connects through, neither of which
        # is where this host itself lives) would misrepresent where the
        # data actually came from. Always guaranteed a home now: the
        # host's own appliance always gets a bundle (see own_targets
        # below), so hostinfo always has somewhere real to attach.
        own_target = EM_IP if mode == "em" else appliance
        own_targets.add(own_target)
        plugins_by_target.setdefault(own_target, set())
        hostinfo_by_target.setdefault(own_target, {})[ip] = raw
        for plugin, plugin_targets in detect_plugins(fields, mode, appliance):
            for plugin_target in plugin_targets:
                plugins_by_target.setdefault(plugin_target, set()).add(plugin)

    if selected_plugins is not None:
        kept_targets = {}
        kept_hostinfo = {}
        for target, plugins in plugins_by_target.items():
            keep = plugins & selected_plugins.get(target, set())
            if keep or target in own_targets:
                kept_targets[target] = keep
                if target in hostinfo_by_target:
                    kept_hostinfo[target] = hostinfo_by_target[target]
        plugins_by_target, hostinfo_by_target = kept_targets, kept_hostinfo

    return ips, plugins_by_target, hostinfo_by_target, verdict_by_ip, unresolved


# target:plugin, optionally :level (0-12) -- the per-plugin debug level David asked for on the Appliance Host
# panel (2026-10-14; the Estate panel already had one). Pairs without a level fall back to the verb's shared
# <level> argument, so older callers keep working unchanged.
TARGET_PLUGIN_PAIR_RE = rf"{TARGET_RE}:{DEBUGSET_PLUGIN_RE}(?::{DEBUGSET_LEVEL_RE})?"
SELECTED_PLUGINS_RE = rf"(?:{TARGET_PLUGIN_PAIR_RE}(?:,{TARGET_PLUGIN_PAIR_RE})*|-|0)"


def _parse_selected_plugins(selected_plugins_token):
    """
    "-" -> None (no selection at all -- caller wants the full auto-
    detected set; not exercised by the real UI, which always sends an
    explicit dict, but kept for API completeness). "0" -> {} (David's
    ask, 2026-08-26: a deliberately EMPTY selection -- every plugin
    unchecked on purpose, e.g. a build that only attaches DB tables or
    collects a plain hostinfo-only bundle -- distinct from "-"/None:
    {} still runs the selected_plugins filter below, correctly zeroing
    out every target's plugin set rather than leaving it unfiltered).
    Otherwise "target:plugin[:level],..." -> {target: set(plugin)} (the
    optional per-plugin level is read separately by
    _parse_selected_plugin_levels). Shape only, matches
    SELECTED_PLUGINS_RE already checked at the dispatch boundary.
    """
    if selected_plugins_token == "-":
        return None
    if selected_plugins_token == "0":
        return {}
    selected = {}
    for pair in selected_plugins_token.split(","):
        target, plugin = pair.split(":")[:2]
        selected.setdefault(target, set()).add(plugin)
    return selected


def _parse_selected_plugin_levels(selected_plugins_token):
    """{(target, plugin): level_str} for every pair in the token that carries its own :level -- pairs
    without one are simply absent, so the caller falls back to the shared level (David's per-plugin debug
    level on the Appliance Host panel, 2026-10-14)."""
    levels = {}
    if selected_plugins_token in ("-", "0"):
        return levels
    for pair in selected_plugins_token.split(","):
        parts = pair.split(":")
        if len(parts) == 3:
            levels[(parts[0], parts[1])] = parts[2]
    return levels


TARGET_DBTABLE_PAIR_RE = rf"{TARGET_RE}:{DATABASE_NAME_RE.pattern[1:-1]}"
SELECTED_DBTABLES_RE = rf"(?:{TARGET_DBTABLE_PAIR_RE}(?:,{TARGET_DBTABLE_PAIR_RE})*|-)"


def _parse_selected_dbtables(selected_dbtables_token):
    """
    Same wire shape as _parse_selected_plugins -- "-" (none selected) or
    "target:database,target:database,..." -> {target: set(database)}.
    David's ask (2026-08-26, corrected from an earlier table-level
    design): attach whole databases (e.g. crowdstrike, tanium) to a
    build's bundle(s), per target since which databases exist genuinely
    differs per box. Internal names here still say "dbtable"/"database"
    interchangeably in a few spots (wire verb/parameter position kept
    stable rather than renaming every reference for a same-day
    correction) -- the VALUE flowing through is always a whole database
    name now, never a table name.
    """
    if selected_dbtables_token == "-":
        return {}
    selected = {}
    for pair in selected_dbtables_token.split(","):
        target, database = pair.split(":", 1)
        selected.setdefault(target, set()).add(database)
    return selected


def _debug_enable_cmd(plugin, level, minutes):
    """Same command shape run_debug_cmd actually executes -- kept as a separate, pure string-builder so the
    preview can show the exact command without running anything, and so it can never drift out of sync with
    what a real debug-enable call does."""
    return f"fstool {plugin} debug {level} {minutes}m"


def do_techsupport_preview(
    ips_csv, level, minutes, selected_plugins_token, selected_dbtables_token, company=None, send=False,
    case_ref=None,
):
    """
    Read-only -- computes and returns the exact command sequence
    do_techsupport_collect (plus the debug-enable app.py fires just
    before it) would run for the given hosts/level/minutes/case_ref,
    without executing anything beyond the read-only hostinfo fetch
    needed to know which plugins/targets are actually involved. David's
    ask: "review the commands that are going to be run on the appliance
    before going ahead." The real bundle filename doesn't exist yet at
    preview time (fstool generates it only once the build actually
    runs), so the collect/scp/rm lines show a "<bundle>" placeholder
    rather than a name that hasn't been created. Flags any plugin that
    already has a debug window active as informational only --
    proceeding will still enable debug and extend it; this doesn't block
    the preview or the build. selected_plugins_token: see
    _parse_selected_plugins -- "-" for the full auto-detected set.
    selected_dbtables_token: see _parse_selected_dbtables -- "-" for
    none requested, re-validated per target against that box's own live
    database list (get_databases) so the preview can't show a database
    dump that would actually get silently dropped at build time.
    company: fstool's own -company value, David's ask 2026-08-26 -- an
    editable override for what used to be a hardcoded company name;
    defaults to DEFAULT_COMPANY when not given.
    """
    company = company or DEFAULT_COMPANY
    selected_plugins = _parse_selected_plugins(selected_plugins_token)
    plugin_levels = _parse_selected_plugin_levels(selected_plugins_token)
    selected_dbtables = _parse_selected_dbtables(selected_dbtables_token)
    ips, plugins_by_target, hostinfo_by_target, verdict_by_ip, unresolved = _group_plugins_by_target(
        ips_csv, selected_plugins
    )
    if not plugins_by_target:
        fail("no relevant plugins found for any of the given host(s)" +
             (f" (unresolved: {', '.join(unresolved)})" if unresolved else ""))

    case_dir = _case_dir_name(case_ref)
    duration = f"{minutes}m"
    now = int(time.time())
    targets_out = []
    for target, plugin_set in sorted(plugins_by_target.items()):
        plugins = sorted(plugin_set)
        target_mode = "em" if target == EM_IP else "appliance"
        already_active = []
        commands = []
        for plugin in plugins:
            until = get_debug_until(plugin, target_mode, target)
            if until > now:
                already_active.append(plugin)
            # per-plugin level when the UI sent one (Appliance Host panel, 2026-10-14), else the shared level
            commands.append(_debug_enable_cmd(plugin, plugin_levels.get((target, plugin), level), minutes))
        commands.append(f"wait {duration}")

        hostinfo_ips = sorted(hostinfo_by_target.get(target, {}).keys())
        # Explicit -- David's ask, 2026-08-26: the actual --attach-file
        # content doesn't just appear, it's a real `fstool hostinfo <ip>`
        # run fresh on THIS target after the wait above (confirmed live:
        # webapp-query.py is a fresh process per SSH call, so this is a
        # genuine post-wait fetch, not stale data reused from an earlier
        # preview) -- showing that step explicitly here, not just
        # implying it via the --attach-file placeholder, matches the
        # same "the preview must show the exact commands, not a hand-
        # waved approximation" principle Round 24 already fixed for the
        # EM preview's mkdir/mv drift.
        for ip in hostinfo_ips:
            commands.append(f"fstool hostinfo {ip}")
        valid_table_names = {t["name"] for t in get_databases(target_mode, None if target == EM_IP else target)}
        databases = sorted(d for d in selected_dbtables.get(target, set()) if d in valid_table_names)
        flag_parts = (
            [f"-p {p}" for p in plugins]
            + [f'--attach-file "<hostinfo-{ip}>"' for ip in hostinfo_ips]
            + [f"--dbtable {t}" for t in databases]
        )
        flags_prefix = "".join(f"{f} " for f in flag_parts)  # empty plugins+no hosts+no tables -> "" (own-
                                                              # appliance general bundle, fstool's default set)
        comment = case_ref or "webapp-multihost"
        send_flag = "--send " if send else ""
        commands.append(f'fstool tech-support {flags_prefix}--comment "{comment}" --pack {send_flag}--company "{company}" -t {duration}')

        centralize_commands, _ = _centralize_command_lines(target, "<bundle>.tgz", "<bundle>-commands.txt", case_dir)
        commands.extend(centralize_commands)

        targets_out.append({
            "target": target, "plugins": plugins, "hosts": hostinfo_ips,
            "already_debug_active": already_active, "commands": commands,
        })

    print(json.dumps({
        "ips": ips, "unresolved": unresolved, "verdicts": verdict_by_ip,
        "case_dir": case_dir, "targets": targets_out,
    }))


def do_techsupport_collect(
    ips_csv, minutes, selected_plugins_token, selected_dbtables_token, company=None, send=False, case_ref=None,
    trace_tgz=False,
):
    """
    The collect phase of the debug-enable -> wait -> collect ->
    centralize sequence David asked for -- called by app.py AFTER it has
    already enabled debug on every relevant plugin (debugsetappliance,
    reusing the existing verb) and waited out the given duration itself.
    That wait deliberately does NOT happen inside this one SSH-invoked
    script -- a multi-hour blocking SSH call is fragile (one network
    blip loses the whole sequence); app.py's own background thread sleeps
    locally between the two separate calls instead. No debug-still-
    active refusal here (unlike the old single-shot design): this call's
    whole purpose is to collect exactly the debug-level data the caller
    just arranged, so an active window is expected, not a problem.
    selected_plugins_token: see _parse_selected_plugins -- must match
    whatever the caller's preceding debug-enable step actually used, so
    the collected bundle covers exactly what was enabled, no more.
    selected_dbtables_token: see _parse_selected_dbtables -- whole
    database dumps have no debug-enable step of their own, so this can
    differ freely from what preview_techsupport showed without
    affecting correctness. company: fstool's own -company value,
    David's ask 2026-08-26 -- defaults to DEFAULT_COMPANY when not given.
    """
    company = company or DEFAULT_COMPANY
    # Display-only fallback so a genuine collect run with no case
    # reference typed still logs to TS_LOG_PATH (see _build_combined_
    # bundle's own log_tag comment for why -- gating this on the bare
    # `case_ref` truthiness left no-case-ref runs completely silent in
    # the popup, which David caught live: a real run was still
    # "collecting" server-side but the popup showed an unrelated
    # earlier run's stale "finished" banner because nothing new had
    # ever been appended for it).
    log_tag = case_ref or "adhoc"
    selected_plugins = _parse_selected_plugins(selected_plugins_token)
    selected_dbtables = _parse_selected_dbtables(selected_dbtables_token)
    ips, plugins_by_target, hostinfo_by_target, verdict_by_ip, unresolved = _group_plugins_by_target(
        ips_csv, selected_plugins, case_ref=log_tag
    )
    if not plugins_by_target:
        fail("no relevant plugins found for any of the given host(s)" +
             (f" (unresolved: {', '.join(unresolved)})" if unresolved else ""))

    _log_ts(log_tag, f"=== techsupportcollect: {len(plugins_by_target)} target(s), hosts {ips} ===")

    # Each target's build is an independent `fstool tech-support`
    # invocation on its OWN box (EM or a specific appliance) -- nothing
    # about one target's build depends on another's, so running them
    # sequentially just adds up their durations for no reason. David's
    # ask, 2026-08-26: "the 3 sessions should be running concurrently"
    # (flagged as a known gap back on 2026-08-25, left sequential at the
    # time as a deliberately separate, riskier change -- now built).
    # subprocess.run releases the GIL while the child process runs, so
    # a plain thread per target genuinely overlaps their wall-clock
    # time rather than just interleaving CPU work. Order of `bundles`
    # in the response is kept stable (matching plugins_by_target's own
    # insertion order), not whichever thread happens to finish first.
    targets = list(plugins_by_target.items())
    # Resolved ONCE, before the concurrent builds start -- otherwise
    # each target's own _centralize_bundle call would independently
    # fall back to _case_dir_name(case_ref)'s adhoc-<timestamp> naming
    # when no case reference was given, and confirmed live (2026-08-26)
    # to genuinely land 3 concurrent targets in 3 DIFFERENT adhoc-
    # <HHMMSS> folders a few seconds apart -- one Proceed action's
    # bundles belong in one case folder regardless of whether a real
    # case_ref was typed.
    case_dir = _case_dir_name(case_ref)

    def _build_one(target, plugin_set):
        comment = case_ref or "webapp-multihost"
        return _build_combined_bundle(
            sorted(plugin_set), target, comment, case_ref, f"-t {minutes}m", hostinfo_by_target.get(target, {}),
            sorted(selected_dbtables.get(target, set())), company, case_dir=case_dir, send=send,
            attach_trace_tgz=trace_tgz,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as executor:
        futures = [executor.submit(_build_one, target, plugin_set) for target, plugin_set in targets]
        bundles = [f.result() for f in futures]

    _log_ts(log_tag, f"=== techsupportcollect finished: {sum(1 for b in bundles if b['ok'])}/{len(bundles)} bundle(s) ok ===")
    print(json.dumps({"ips": ips, "verdicts": verdict_by_ip, "unresolved": unresolved, "bundles": bundles}))


def do_techsupport_window_appliance(target, start_epoch, end_epoch, plugins_csv, case_ref=None):
    """
    Appliance-addressed version of the historical-window tech-support
    bundle (both start and end already in the past by the time the
    caller reaches here -- the app decides that upstream, in
    /debugset's mode=window handling). Uses fstool's own
    "-t utc:<start> -t utc:<end>" range syntax against already-rotated
    logs, rather than live debug -- confirmed live (Aug 24 2026) that a
    10-minute window produces exactly "Since: <start> Until: <end>" in
    the tool's own output, older epoch first. Debug itself can never be
    backdated -- enabling it is a real configuration change to the
    plugin that only ever takes effect from the moment it's actually
    applied, which is exactly why a fully-past window falls back to
    this rather than trying to start debug at all.

    Same debug-still-active refusal as do_techsupport_multi, scoped to
    plugins_csv on a directly-addressed target rather than an
    auto-detected set resolved from a single host's IP. All plugins
    given collect in a single combined bundle for this one target (see
    _build_combined_bundle), same as the multi-host path.
    """
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    installed = get_installed_plugins(mode, appliance)
    plugins = plugins_csv.split(",")
    for plugin in plugins:
        if plugin not in installed:
            fail(f"'{plugin}' is not an installed plugin on {target}")

    now = int(time.time())
    still_active = []
    for plugin in plugins:
        until = get_debug_until(plugin, mode, appliance)
        if until > now:
            still_active.append({"plugin": plugin, "debug_until_epoch": until, "seconds_remaining": until - now})
    if still_active:
        print(json.dumps({
            "error": "debug window still active on one or more relevant plugins -- wait before building the bundle",
            "still_active": still_active,
        }))
        sys.exit(3)

    plugin_target = EM_IP if mode == "em" else appliance
    comment = f"webapp-{target.replace('.', '-')}-window" + (f"-{case_ref}" if case_ref else "")
    time_args = f"-t utc:{start_epoch} -t utc:{end_epoch}"
    bundle = _build_combined_bundle(plugins, plugin_target, comment, case_ref, time_args)

    print(json.dumps({"target": target, "window": {"start": start_epoch, "end": end_epoch}, "bundles": [bundle]}))


def do_techsupport_target_collect(target, plugins_csv, duration, company=None, send=False, case_ref=None,
                                  trace_tgz=0, hostinfo_all=0, dbtables=None):
    """
    Estate mode (David 2026-10-02): collect ONE bundle on an explicit target box (appliance or EM) with
    an explicit plugin list -- no host scoping. Debug is enabled separately by the caller via
    debugsetappliance (per-plugin levels); this only collects. plugins_csv "-" = general bundle (no -p).
    Plugins not installed on this box are dropped here so one missing plugin can't fail the box.

    David 2026-10-09: three optional attach-ins, each embedded into this box's bundle --
      trace_tgz=1     the Enhanced Trace archive (Trace_cu*, after the trace window)
      hostinfo_all=1  the full `fstool hostinfo all` dump
      dbs=1           this box's own significant DB tables (fstool db diskspace) via --dbtable,
                      the same set the single-appliance panel offers (resolved per box).
    """
    company = company or DEFAULT_COMPANY
    log_tag = case_ref if (case_ref and case_ref != "-") else "adhoc"
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    plugins = [] if plugins_csv == "-" else plugins_csv.split(",")
    if plugins:
        installed = get_installed_plugins(mode, appliance)
        plugins = [p for p in plugins if p in installed]
    # David 2026-10-09: the Estate panel now selects specific DB tables (not a blanket "all").
    # _build_combined_bundle re-validates each against this box's own db-diskspace list, so tables
    # not present here are simply dropped -- a selection spanning several boxes is safe.
    databases = None
    if dbtables and dbtables != "-":
        databases = dbtables.split(",")
    case_dir = _case_dir_name(case_ref if case_ref != "-" else None)
    bundle = _build_combined_bundle(
        sorted(plugins), target, (case_ref if case_ref and case_ref != "-" else "webapp-estate"),
        (case_ref if case_ref != "-" else None), f"-t {duration}", None, databases, company, case_dir=case_dir,
        send=send, attach_trace_tgz=(str(trace_tgz) == "1"), attach_hostinfo_all=(str(hostinfo_all) == "1"),
    )
    print(json.dumps({"target": target, "bundles": [bundle]}))


def do_techsupport_em(duration, company=None, send=False, case_ref=None):
    """
    A general, EM-wide tech-support bundle -- unlike do_techsupport_collect,
    there's no host to derive a relevant-plugin list from, so this runs
    fstool's own default category set (no -p) rather than guessing which
    plugins matter. Exists specifically so the EM can get the same
    "build tech-support bundle" + case-reference/directory-grouping
    treatment as a looked-up host, distinct from runshowerrors (do_run_
    show_errors) which is a deliberately ephemeral review snapshot that
    deletes itself -- the case-reference ask is about bundles that are
    actually kept, so it needs its own real, persisted build. company:
    fstool's own -company value, David's ask 2026-08-26 -- defaults to
    DEFAULT_COMPANY when not given.
    """
    comment = "webapp-em" + (f"-{case_ref}" if case_ref else "")
    log_tag = case_ref or "adhoc"
    _log_ts(log_tag, "=== techsupportem: general EM bundle ===")
    bundle = _build_combined_bundle(None, EM_IP, comment, case_ref, f"-t {duration}", company=company, send=send)
    _log_ts(log_tag, f"=== techsupportem finished: {'ok' if bundle['ok'] else 'FAILED'} ===")
    print(json.dumps({"target": EM_IP, "bundles": [bundle]}))


def do_techsupport_em_preview(duration, company=None, send=False, case_ref=None):
    """
    Read-only preview of exactly what do_techsupport_em would run --
    same reasoning as do_techsupport_preview for the host path (David's
    ask: review the commands before proceeding), added specifically
    because app.py's EM preview used to be hand-written text in a
    completely different file that had drifted out of sync with what
    actually runs (caught live 2026-08-25: wrong -comment value, missing
    mkdir -p, one combined mv line shown instead of the real two separate
    ones). The comment string here is intentionally copy-pasted from
    do_techsupport_em's own -- not shared via a helper, since it's one
    expression, but kept immediately next to it so a future change to
    one is hard to miss updating the other.
    """
    company = company or DEFAULT_COMPANY
    comment = "webapp-em" + (f"-{case_ref}" if case_ref else "")
    send_flag = "--send " if send else ""
    ts_cmd = f'fstool tech-support --comment "{comment}" --pack {send_flag}--company "{company}" -t {duration}'
    case_dir = _case_dir_name(case_ref)
    centralize_commands, _ = _centralize_command_lines(EM_IP, "<bundle>.tgz", "<bundle>-commands.txt", case_dir)
    commands = [ts_cmd] + centralize_commands
    print(json.dumps({
        "case_dir": case_dir,
        "targets": [{"target": EM_IP, "plugins": ["general"], "hosts": [], "already_debug_active": [], "commands": commands}],
    }))


def _parse_nprules():
    """
    rule_id (str) -> {name, enabled, inner_rules: [{id, name, action_enabled}]}
    Only top-level <RULE> elements are relevant here -- nptree.xml's
    <POLICY ID=.../> entries always reference a top-level RULE, never an
    INNER_RULE directly (confirmed by cross-checking real IDs before
    writing this). Each INNER_RULE's own action-enabled state is carried
    too, since "which sub-rule currently has a live action" is exactly
    the kind of thing today's investigation (the reject=dummy action)
    depended on.
    """
    root = ET.parse(NPRULES_XML).getroot()
    rules = {}
    for rule_el in root.iter("RULE"):
        rid = rule_el.get("ID")
        if rid is None:
            continue
        inner = []
        for inner_el in rule_el.iter("INNER_RULE"):
            action_el = inner_el.find("ACTION")
            inner.append({
                "id": inner_el.get("ID"),
                "name": inner_el.get("NAME"),
                "action_enabled": bool(action_el is not None and action_el.get("DISABLED") == "false"),
            })
        rules[rid] = {
            "name": rule_el.get("NAME"),
            "enabled": rule_el.get("ENABLED") == "true",
            "inner_rules": inner,
        }
    return rules


def _parse_policy_folder(folder_el, rule_map):
    node = {"id": folder_el.get("ID"), "name": folder_el.get("NAME"), "type": "folder", "children": []}
    policies_el = folder_el.find("POLICIES")
    if policies_el is not None:
        for policy_el in policies_el.findall("POLICY"):
            pid = policy_el.get("ID")
            rule = rule_map.get(pid)
            if rule is None:
                continue
            node["children"].append({
                "id": pid,
                "name": rule["name"],
                "type": "rule",
                "enabled": rule["enabled"],
                "children": [
                    {"id": ir["id"], "name": ir["name"], "type": "inner_rule",
                     "action_enabled": ir["action_enabled"], "children": []}
                    for ir in rule["inner_rules"]
                ],
            })
    for child_folder in folder_el.findall("POLICY_FOLDER"):
        node["children"].append(_parse_policy_folder(child_folder, rule_map))
    return node


# Bumped whenever build_policy_tree()'s output shape/logic changes, so a
# disk-cached tree from an older version of this script (keyed only on
# nptree.xml/nprules.xml's own mtimes, which don't change just because
# this script was redeployed) gets rebuilt instead of silently served
# stale-shaped.
POLICY_TREE_CACHE_VERSION = 3


def build_policy_tree():
    """
    The real full folder/rule tree in nptree.xml, sourced structurally
    from whatever's actually in the file on THIS deployment -- no folder
    name is ever assumed or hardcoded.

    Confirmed live 2026-09-13 (this box): nptree.xml's own document root
    is itself a <POLICY_FOLDER> (ID "0", NAME "Policy Folders") that
    already contains the entire real tree -- named tenant/customer
    folders (this environment has several distinct top-level tenant
    folders) nested two levels down inside a generic inner "Policy
    Folders" sub-container, and separate folders (e.g. general test/
    monitoring folders) only one level down -- i.e. real top-level
    folders on this deployment sit at inconsistent depths, so parsing
    the document root directly (which walks every POLICY_FOLDER beneath
    it recursively, same as it always has) is what actually finds all
    of them, not a fixed-depth or fixed-name scope. This is also
    exactly why the 2026-08-28 diagnostic bug happened: a single-
    tenant-only name filter silently missed one of those other
    folders, which was live-matching real hosts the whole time.

    Falls back to wrapping every direct top-level POLICY_FOLDER under a
    synthetic root only if some other deployment's nptree.xml root ever
    ISN'T itself a POLICY_FOLDER -- never observed here, but the parser
    shouldn't hard-fail on a differently-shaped document elsewhere.

    Cached to disk, rebuilt only if nptree.xml/nprules.xml changed since
    (or this script's cache format did) -- both are multi-MB and parsing
    them fresh on every request isn't necessary for a structure that
    changes rarely.
    """
    if os.path.isfile(POLICY_TREE_CACHE):
        try:
            cache_mtime = os.path.getmtime(POLICY_TREE_CACHE)
            src_mtime = max(os.path.getmtime(NPTREE_XML), os.path.getmtime(NPRULES_XML))
            if cache_mtime >= src_mtime:
                with open(POLICY_TREE_CACHE) as f:
                    cached = json.load(f)
                if cached.get("_cache_version") == POLICY_TREE_CACHE_VERSION:
                    return cached["tree"]
        except (OSError, json.JSONDecodeError, KeyError, TypeError):
            pass

    rule_map = _parse_nprules()
    root = ET.parse(NPTREE_XML).getroot()
    if root.tag == "POLICY_FOLDER":
        result = _parse_policy_folder(root, rule_map)
    else:
        result = {
            "id": None,
            "name": "All Policies",
            "type": "folder",
            "children": [_parse_policy_folder(el, rule_map) for el in root.findall("POLICY_FOLDER")],
        }
    try:
        with open(POLICY_TREE_CACHE, "w") as f:
            json.dump({"_cache_version": POLICY_TREE_CACHE_VERSION, "tree": result}, f)
    except OSError:
        pass
    return result


def get_last_checked_rules(ip, mode, appliance):
    """
    The most recently *evaluated* rule_id(s) for this host, from
    eval_status -- the record of every rule checked, not just ones that
    fired an action (that's np_action). Several rules typically tie at
    the same timestamp in one evaluation pass (confirmed on a real host
    before building this: 4 rule_ids sharing one second) -- all of them
    are returned, not just one, since they together represent that
    pass's full result.
    """
    int_ip = ip_to_int(ip)
    sql = f"SELECT rule_id, time FROM eval_status WHERE primary_id={int_ip} ORDER BY time DESC LIMIT 20;"
    if mode == "em":
        out, err, rc = run(["psql", "-t", "-F", "|", "-c", sql], timeout=20)
    else:
        out, err, rc = ssh_appliance(appliance, f"psql -t -F '|' -c \"{sql}\"", timeout=20)

    rows = []
    for line in out.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 2 or not parts[0] or not parts[1].isdigit():
            continue
        rows.append((parts[0], int(parts[1])))
    if not rows:
        return {"last_checked_time": None, "rule_ids": []}
    max_time = max(t for _, t in rows)
    ids = sorted({rid for rid, t in rows if t == max_time})
    return {"last_checked_time": max_time, "rule_ids": ids}


def parse_window(window_str):
    """'<N>h' | '<N>d' | '<N>w' -> seconds. Returns None if malformed."""
    m = re.fullmatch(r"(\d{1,4})([hdw])", window_str)
    if not m:
        return None
    n, unit = int(m.group(1)), m.group(2)
    return n * {"h": 3600, "d": 86400, "w": 604800}[unit]


def get_matched_rule_ids(ip, mode, appliance, window_seconds):
    """
    Distinct rule_ids "matched" (fired an action, per np_action, OR simply
    evaluated as a match, per eval_status) within the given window -- a
    real time-bounded query, not a client-side filter over whatever a
    handful of most-recent rows happen to cover. That distinction matters
    for a "last 2 weeks" style window: the UI's policy_history table only
    ever shows the 40 most-recent np_action rows, which on an active host
    might span a few hours, not two weeks -- filtering client-side over
    just those 40 would silently under-report matches for a wide window.
    """
    int_ip = ip_to_int(ip)
    cutoff = int(time.time()) - window_seconds
    queries = (
        f"SELECT DISTINCT rule_id FROM np_action WHERE primary_id={int_ip} AND time>={cutoff} AND rule_id IS NOT NULL;",
        f"SELECT DISTINCT rule_id FROM eval_status WHERE primary_id={int_ip} AND time>={cutoff};",
    )
    ids = set()
    for sql in queries:
        if mode == "em":
            out, err, rc = run(["psql", "-t", "-c", sql], timeout=25)
        else:
            out, err, rc = ssh_appliance(appliance, f"psql -t -c \"{sql}\"", timeout=25)
        for line in out.splitlines():
            v = line.strip()
            if v:
                ids.add(v)
    return sorted(ids)


def do_history(ip, window_str):
    window_seconds = parse_window(window_str)
    if window_seconds is None:
        fail("invalid window format -- expected <N>h, <N>d, or <N>w")
    mode, appliance = get_assigned_to(ip)
    if mode is None:
        fail(f"could not determine managing appliance for {ip}")

    raw, err, rc = (run(["fstool", "hostinfo", ip], timeout=30) if mode == "em"
                     else ssh_appliance(appliance, f"fstool hostinfo {ip}", timeout=30))
    fields = parse_hostinfo_lines(raw)
    connection_since = get_connection_since(fields, classify_wired_wireless(fields))

    rows = get_policy_history(ip, mode, appliance, window_seconds=window_seconds, limit=500,
                               connection_since=connection_since)
    print(json.dumps({
        "ip": ip, "window": window_str,
        "connection_since": format_epoch(connection_since),
        "policy_history": rows,
    }))



# ---------------------------------------------------------------------
# Endpoint roaming -- David's ask, 2026-09-18: which switches/ports and
# wireless APs a device was seen connected to over an adjustable window,
# with counts, so the console can draw a "roaming" graph.
#
# Source: the managing appliance's source_log table -- every per-property
# learn/update for the host, one row per change, `time` in epoch
# MILLISECONDS (confirmed in Client Activity Log Tool, 2026-08-19), the
# property's display name in `name` and its value in `details`. The
# switch/AP properties used here were confirmed live on a lab appliance
# 2026-09-18 ("Switch IP/FQDN", "Switch Port Name", "Switch Port Connect"
# = Connected/Disconnected, "WLAN AP Name", "WLAN SSID", "WLAN BSSID",
# ...). ALWAYS time-bounded: an unbounded source_log query for one host
# ran 10+ minutes live; a bounded one returns in well under a second.
# ---------------------------------------------------------------------
ROAMING_PROPS = (
    "Switch IP/FQDN", "Switch Hostname", "Switch Port Name", "Switch Port Alias", "Switch Port Connect",
    "WLAN AP Name", "WLAN AP Location", "WLAN BSSID", "WLAN SSID", "WLAN Association Status",
    "WLAN Client Connectivity Status",
)
ROAMING_SEP = "#~#"


def get_roaming(ip, mode, appliance, window_seconds, aliases=None, this_mac=None, extra_boxes=()):
    """-> {"nodes": [...], "events": [...], "rows": n} -- stints on each switch/port or AP/SSID the
    host was connected to inside the window, built by replaying source_log in time order."""
    int_ip = ip_to_int(ip)
    now = int(time.time())
    cutoff_ms = (now - window_seconds) * 1000
    names = ", ".join("'" + p + "'" for p in ROAMING_PROPS)
    # every identity that carried this host's hostname in the window (randomised MACs, re-created
    # records) -- David's ask 2026-09-18: cross-check by the Android name, not just the MAC
    # Only identities with real evidence are merged into the graph: the host's own (MAC, IP), plus
    # aliases seen more than once on a unicast address. A single DHCP-hostname sighting or a
    # multicast "IP" is shown in the identity table but must not pull another device's ports in --
    # the lab Pi's hostname was also claimed once by a VMware MAC, whose Fa0/1 then leaked into
    # the Pi's graph (2026-09-18).
    this_mac = (this_mac or "").lower() or None
    merged_ids = {}     # (mac, ip) -> label
    for a in (aliases or []):
        a["merged"] = False
        if a.get("current") and a.get("mac"):
            this_mac = a["mac"]
    for a in (aliases or []):
        why = None
        if not a.get("current"):
            if a.get("count", 0) < 2:
                why = "single sighting"
            elif a["ip"].split(".")[0].isdigit() and (int(a["ip"].split(".")[0]) >= 224 or a["ip"] == "0.0.0.0"):
                why = "not a unicast address"
        if why:
            a["skipped"] = why
            continue
        a["merged"] = True
        merged_ids[(a.get("mac") or "", a["ip"])] = f"{a.get('mac') or '?'} @ {a['ip']}"
    merged_ids.setdefault((this_mac or "", ip), f"{this_mac or '?'} @ {ip}")
    ids = {ip_to_int(i) for m, i in merged_ids}
    macs = {m for m, i in merged_ids if m}
    where_id = f"primary_id IN ({', '.join(str(i) for i in sorted(ids))})"
    if macs:
        where_id = f"({where_id} OR id IN ({', '.join(_sql_str(m) for m in sorted(macs))}))"
    sql = (
        f"SELECT time, name, coalesce(details,''), coalesce(status,''), coalesce(id,''), primary_id FROM source_log "
        f"WHERE {where_id} AND time>={cutoff_ms} AND name IN ({names}) ORDER BY time LIMIT 20000;"
    )
    # every known box, in parallel: the managing appliance, the EM (the wireless plugin writes the
    # WLAN rows into the EM's own source_log here) and any other appliance that held the host before
    # a re-assignment. Deduped below.
    # the managing appliance, the EM, and only those other boxes where an identity of this host
    # was actually found -- not a blind query of every appliance
    alias_boxes = [b.strip() for a in (aliases or []) for b in a.get("boxes", "").split(",") if b.strip()]
    targets = list(dict.fromkeys([EM_IP] + ([appliance] if appliance else []) + alias_boxes + list(extra_boxes)))
    own = EM_IP if mode == "em" else appliance
    results = _parallel_target_map(targets, lambda t: _psql_on(t, sql, timeout=120, stmt_timeout_ms=110000))
    if results.get(own, ("", 1))[1] != 0:
        fail(f"source_log query failed on {own}")
    outs = [out for out, rc in results.values() if rc == 0]
    incomplete = sorted(t for t, (out, rc) in results.items() if rc != 0)

    seen = set()
    per_identity = {}   # identity label -> [(t, name, details)]
    n_rows = 0
    for out in outs:
        for line in out.splitlines():
            parts = line.split(ROAMING_SEP)
            if len(parts) != 6 or not parts[0].strip().isdigit():
                continue
            t = int(parts[0]) // 1000
            name, details, status = parts[1].strip(), parts[2].strip(), parts[3].strip()
            if status.lower() == "failed" or details.startswith("Failed to learn"):
                continue
            row_mac, row_ip = parts[4].strip().lower(), int_to_ip(parts[5].strip())
            # a row belongs to a merged identity by exact (MAC, IP) match; the host's own MAC on
            # another address, or its IP under a blank MAC, count as the host itself
            ident = merged_ids.get((row_mac, row_ip))
            if ident is None:
                if row_ip == ip or (this_mac and row_mac == this_mac):
                    ident = merged_ids[(this_mac or "", ip)]
                else:
                    continue
            k = (ident, t, name, details)
            if k in seen:
                continue
            seen.add(k)
            n_rows += 1
            per_identity.setdefault(ident, []).append((t, name, details))

    # replay every identity on its own (its own switch/port state), then merge the nodes: mixing
    # two identities' events through one state machine pairs one device's switch with another's port
    nodes, stints, timeline = {}, [], []
    for ident, ev in per_identity.items():
        ev.sort()
        i_nodes, i_stints, i_timeline = _replay_roaming_events(ev, now)
        for key, n in i_nodes.items():
            m = nodes.get(key)
            if m is None:
                m = nodes[key] = dict(n, identities=[])
            else:
                m["count"] += n["count"]
                m["seconds"] += n["seconds"]
                m["first"] = min(m["first"], n["first"])
                m["last"] = max(m["last"], n["last"])
                m["still_connected"] = m["still_connected"] or n["still_connected"]
            m["identities"].append(ident)
        stints.extend(i_stints)
        for e in i_timeline:
            e["identity"] = ident
        timeline.extend(i_timeline)
    timeline.sort(key=lambda e: e["t"])
    out_nodes = sorted(nodes.values(), key=lambda n: (-n["count"], -n["seconds"]))
    for n in out_nodes:
        n["first_display"] = format_epoch(n["first"])
        n["last_display"] = format_epoch(n["last"])
    return {"nodes": out_nodes, "events": timeline[-400:], "rows": n_rows, "incomplete": incomplete,
            "identities_merged": sorted(merged_ids.values()),
            "from": format_epoch(now - window_seconds), "to": format_epoch(now)}


def _replay_roaming_events(events, now):
    """One identity's time-ordered (t, name, details) source_log events -> (nodes, stints, timeline).
    One open "stint" per medium (wired / wireless); a stint = a spell on one node."""
    nodes = {}          # key -> node dict
    stints = []         # (key, start, end|None)
    open_stint = {"wired": None, "wireless": None}
    cur = {"sw": None, "sw_name": None, "port": None, "alias": None, "ap": None, "ap_loc": None, "ssid": None, "bssid": None}
    timeline = []

    def close(medium, t):
        st = open_stint[medium]
        if st is not None and st[2] is None:
            st[2] = t
        open_stint[medium] = None

    def open_(medium, key, label, sub, kind, t):
        st = open_stint[medium]
        if st is not None and st[0] == key and st[2] is None:
            return
        close(medium, t)
        st = [key, t, None]
        stints.append(st)
        open_stint[medium] = st
        n = nodes.get(key)
        if n is None:
            n = nodes[key] = {"key": key, "kind": kind, "label": label, "sub": sub, "count": 0,
                              "first": t, "last": t, "seconds": 0}
        n["count"] += 1
        n["first"] = min(n["first"], t)
        n["last"] = max(n["last"], t)
        timeline.append({"time": format_epoch(t), "t": t, "kind": kind, "label": label, "sub": sub, "event": "connected"})

    for t, name, details in events:
        # "Property value cleared: Switch Port Name - Fa0/8; Context: Purger" -- the property was
        # removed (purger, or the plugin dropping it), not a new value: treat as a disconnect
        if details.startswith("Property value cleared"):
            medium = "wired" if name.startswith("Switch") else "wireless"
            if open_stint[medium] is not None:
                k = open_stint[medium][0]
                timeline.append({"time": format_epoch(t), "t": t, "kind": nodes[k]["kind"], "label": nodes[k]["label"],
                                 "sub": nodes[k]["sub"], "event": "cleared"})
            close(medium, t)
            for f in ({"Switch IP/FQDN": "sw", "Switch Hostname": "sw_name", "Switch Port Name": "port",
                       "Switch Port Alias": "alias", "WLAN AP Name": "ap", "WLAN AP Location": "ap_loc",
                       "WLAN SSID": "ssid", "WLAN BSSID": "bssid"}.get(name),):
                if f:
                    cur[f] = None
            continue
        if name in ("Switch IP/FQDN", "Switch Hostname", "Switch Port Name", "Switch Port Alias"):
            field = {"Switch IP/FQDN": "sw", "Switch Hostname": "sw_name", "Switch Port Name": "port",
                     "Switch Port Alias": "alias"}[name]
            if field == "port" and details != cur["port"]:
                cur["alias"] = None          # the alias belongs to the port; a new port's alias arrives as its own event
            cur[field] = details or None
            if cur["sw"] and cur["port"]:
                key = "sw:" + cur["sw"] + "/" + cur["port"]
                label = cur["sw"] + (f" ({cur['sw_name']})" if cur["sw_name"] and cur["sw_name"] != cur["sw"] else "")
                sub = cur["port"] + (f" -- {cur['alias']}" if cur["alias"] else "")
                open_("wired", key, label, sub, "switch", t)
                if key in nodes:
                    nodes[key]["last"] = max(nodes[key]["last"], t)
        elif name == "Switch Port Connect":
            if details.lower().startswith("disconnect"):
                if open_stint["wired"] is not None:
                    timeline.append({"time": format_epoch(t), "t": t, "kind": "switch",
                                     "label": nodes[open_stint["wired"][0]]["label"],
                                     "sub": nodes[open_stint["wired"][0]]["sub"], "event": "disconnected"})
                close("wired", t)
            elif details.lower().startswith("connect") and cur["sw"] and cur["port"]:
                key = "sw:" + cur["sw"] + "/" + cur["port"]
                open_("wired", key, nodes[key]["label"] if key in nodes else cur["sw"],
                      nodes[key]["sub"] if key in nodes else cur["port"], "switch", t)
        elif name in ("WLAN AP Name", "WLAN AP Location", "WLAN SSID", "WLAN BSSID"):
            field = {"WLAN AP Name": "ap", "WLAN AP Location": "ap_loc", "WLAN SSID": "ssid", "WLAN BSSID": "bssid"}[name]
            cur[field] = details or None
            if cur["ap"]:
                key = "ap:" + cur["ap"] + "/" + (cur["ssid"] or "")
                sub = (cur["ssid"] or "") + (f"  {cur['bssid']}" if cur["bssid"] else "") \
                    + (f"  [{cur['ap_loc']}]" if cur["ap_loc"] else "")
                open_("wireless", key, cur["ap"], sub.strip(), "ap", t)
                if key in nodes:
                    nodes[key]["last"] = max(nodes[key]["last"], t)
        elif name in ("WLAN Association Status", "WLAN Client Connectivity Status"):
            low = details.lower()
            if low.startswith(("disassoc", "disconnect", "not ")):
                if open_stint["wireless"] is not None:
                    k = open_stint["wireless"][0]
                    timeline.append({"time": format_epoch(t), "t": t, "kind": "ap", "label": nodes[k]["label"],
                                     "sub": nodes[k]["sub"], "event": "disconnected"})
                close("wireless", t)
            elif low.startswith(("assoc", "connect")) and cur["ap"]:
                key = "ap:" + cur["ap"] + "/" + (cur["ssid"] or "")
                open_("wireless", key, cur["ap"], nodes[key]["sub"] if key in nodes else (cur["ssid"] or ""), "ap", t)

    for key, start, end in stints:
        nodes[key]["seconds"] += (end if end is not None else now) - start
    for n in nodes.values():
        n["still_connected"] = any(k == n["key"] and e is None for k, s, e in stints)
    return nodes, stints, timeline



# ---------------------------------------------------------------------
# Identity cross-check + "why is this undetermined" notes -- David,
# 2026-09-18, after his Android phone came up as a brand-new host with one field:
# a phone on a randomised MAC that had been away for more than the host
# TTL (purge.host.ttl.sec, 3 days here) is purged and re-created as "New
# Host", while DHCP keeps handing it the same IP by name. source_log
# keeps the old history (keyed by IP + MAC), so the DHCP/NetBIOS hostname
# is the thread that ties the identities together.
# ---------------------------------------------------------------------
ALIAS_PROPS = ("DHCP Hostname", "NetBIOS Hostname", "Hostname")
# hostnames too generic to tie two records together as one device
GENERIC_HOSTNAMES = {"android", "iphone", "ipad", "localhost", "unknown", "ubuntu", "windows", "pc", "laptop",
                     "desktop", "macbook", "macbook-pro", "macbook-air", "galaxy", "oneplus", "pixel", "phone",
                     "printer", "server", "host", "device", "linux", "debian", "raspberrypi", "kali", "?", "???"}
# Caps for the hostname cross-check. Lesson from the first customer run (2026-09-18, 10 appliances):
# a 150s SSH cap with no server-side limit left full-table scans grinding on 8 production
# appliances after this side gave up, and the lookup took 188s for nothing. Now: a Postgres
# statement_timeout on every query (the scan really stops), a size gate before any hostname scan
# is attempted, and the search scoped to the boxes this host's record actually points at.
ALIAS_QUERY_TIMEOUT = 75            # SSH-side cap, seconds
ALIAS_STMT_TIMEOUT_MS = 60000       # server-side statement_timeout for the hostname scan
ALIAS_MAX_SOURCE_LOG_ROWS = 30_000_000   # above this the scan cannot finish in time -- skipped, and said so
ALIAS_CACHE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "alias-cache")
ALIAS_CACHE_MAX_AGE = 2 * 3600      # roaming reuses the lookup's identities this long instead of searching again


def int_to_ip(n):
    try:
        n = int(n) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return str(n)
    return ".".join(str((n >> s) & 255) for s in (24, 16, 8, 0))


def _sql_str(s):
    return "'" + s.replace("'", "''") + "'"


def _psql_on(target, sql, timeout=60, stmt_timeout_ms=None):
    """(out, rc) of a read-only psql on the EM (target == EM_IP) or a managed appliance, with a
    server-side statement_timeout a little under the SSH cap so a query this side stops waiting
    for is cancelled on the box too (verified 2026-09-18 locally and over ssh: "canceling statement
    due to statement timeout"). Timed per box into the lookup log."""
    t0 = time.time()
    stmt_ms = stmt_timeout_ms or max(5000, (timeout - 5) * 1000)
    if target == EM_IP:
        out, err, rc = run(["env", f"PGOPTIONS=-c statement_timeout={stmt_ms}",
                            "psql", "-t", "-A", "-F", ROAMING_SEP, "-c", sql], timeout=timeout)
    else:
        out, err, rc = ssh_appliance(target, f"PGOPTIONS='-c statement_timeout={stmt_ms}' "
                                             f"psql -t -A -F '{ROAMING_SEP}' -c \"{sql}\"", timeout=timeout)
    why = ""
    if rc != 0:
        why = " (statement timeout on the box)" if "statement timeout" in (err or "") else f" err={(err or '').strip()[:120]!r}"
    _log_lookup(f"source_log query on {target}: rc={rc} elapsed={time.time()-t0:.2f}s rows={out.count(chr(10))}{why}")
    return out if rc == 0 else "", rc


def _source_log_rows(target):
    """Estimated row count of source_log on a box (pg_class.reltuples -- instant, no scan) -> int|None."""
    out, rc = _psql_on(target, "SELECT reltuples::bigint FROM pg_class WHERE relname='source_log';", timeout=15)
    v = out.strip()
    return int(v) if rc == 0 and v.lstrip("-").isdigit() else None


def history_boxes(fields, mode, appliance):
    """The boxes this host's own record points at: the EM, its managing appliance, and every
    appliance that contributed a field (resolved from each field's `plugin@<node id>` source). The
    hostname cross-check searches these instead of every appliance in the estate."""
    node_map = get_node_map()
    boxes = [EM_IP] + ([appliance] if appliance else [])
    for f in fields:
        b = resolve_source_appliance(f.get("source"), node_map)
        if b:
            boxes.append(b)
    return list(dict.fromkeys(boxes))


def _alias_cache_path(ip):
    return os.path.join(ALIAS_CACHE_DIR, ip.replace(".", "-") + ".json")


def alias_cache_write(ip, aliases, failed, skipped, known_boxes):
    try:
        os.makedirs(ALIAS_CACHE_DIR, exist_ok=True)
        with open(_alias_cache_path(ip), "w") as f:
            json.dump({"ts": int(time.time()), "aliases": aliases, "failed": failed, "skipped": skipped,
                       "known_boxes": known_boxes}, f)
    except OSError as e:
        _log_lookup(f"identity aliases: cache write failed: {e}")


def alias_cache_read(ip):
    """-> (aliases, failed, skipped, age_seconds) from the last IP Lookup of this host, or None if
    there is none young enough. David 2026-09-18: roaming waits for the lookup's identities, it
    does not go searching on its own."""
    try:
        with open(_alias_cache_path(ip)) as f:
            d = json.load(f)
        age = int(time.time()) - int(d.get("ts", 0))
        if age <= ALIAS_CACHE_MAX_AGE:
            return d.get("aliases", []), d.get("failed", []), d.get("skipped", []), d.get("known_boxes", []), age
    except (OSError, ValueError):
        pass
    return None


def get_identity_aliases(ip, mode, appliance, fields, window_seconds=28 * 86400, targets=None, probe_targets=None):
    """Every (MAC, IP) pair that carried this host's DHCP/NetBIOS hostname in source_log inside the
    window, on EVERY known box (a host's history moves between appliances with its assignment; the
    lookup window is at least 90 days here because a purged-and-recreated record is exactly the
    case this exists for) -> ([{mac, ip, first_display, last_display, count, current, boxes, names}],
    [boxes that did not answer], [{"box", "rows"} skipped because source_log is too large to scan],
    [boxes whose source_log knows this IP at all]).

    Scope (customer lesson 2026-09-18): the cheap, indexed per-IP probe runs on every box (probe_targets)
    -- it is milliseconds and it tells us which boxes hold any history for this IP, including the
    previous managing appliance of a purged-and-recreated record. Only those boxes, plus the EM, the
    managing appliance and the boxes that contributed fields (targets), get the heavy hostname scan."""
    cutoff_ms = (int(time.time()) - max(window_seconds, 90 * 86400)) * 1000
    if targets is None:
        targets = history_boxes(fields, mode, appliance)
    own = EM_IP if mode == "em" else appliance
    if probe_targets is None:
        probe_targets = list(dict.fromkeys([own, EM_IP]))
    props = ", ".join(_sql_str(p) for p in ALIAS_PROPS)
    names = set()
    for f in ("dhcp_hostname", "dhcp_hostname_v2", "nbthost", "hostname"):
        v = get_field(fields, f)
        if v and v not in ("???", ""):
            names.add(v)
            if "." in v and f == "hostname":
                names.add(v.split(".", 1)[0])
    # a brand-new record (the phone in its first minutes: one field) has no hostname yet, but the
    # DHCP server handed it the same IP -- the old rows under that IP still carry the name
    own_sql = (f"SELECT DISTINCT coalesce(details,'') FROM source_log WHERE primary_id={ip_to_int(ip)} "
               f"AND name IN ({props}) AND time>={cutoff_ms} AND coalesce(status,'')<>'Failed';")
    known_boxes = []
    for box, (out, rc) in _parallel_target_map(list(dict.fromkeys(list(probe_targets) + [own, EM_IP])),
                                               lambda t: _psql_on(t, own_sql, timeout=ALIAS_QUERY_TIMEOUT)).items():
        if rc == 0 and out.strip():
            names.update(v.strip() for v in out.splitlines())
            known_boxes.append(box)
    targets = list(dict.fromkeys(list(targets) + known_boxes))
    names = {n for n in names if len(n) >= 3 and n.lower() not in GENERIC_HOSTNAMES
             and not n.startswith("Property value cleared")}
    _log_lookup(f"identity aliases: hostnames to cross-check: {sorted(names)} on {targets}")
    if not names:
        return [], [], [], sorted(known_boxes)
    # size gate: the hostname search is a scan of the window; a box whose source_log is too big to
    # finish inside the statement timeout is skipped up front and named, not left grinding
    sizes = _parallel_target_map(targets, _source_log_rows)
    skipped = [{"box": t, "rows": n} for t, n in sizes.items() if n is not None and n > ALIAS_MAX_SOURCE_LOG_ROWS]
    if skipped:
        _log_lookup("identity aliases: skipped (source_log too large): " + ", ".join(f"{s['box']}={s['rows']}" for s in skipped))
    targets = [t for t in targets if not any(s["box"] == t for s in skipped)]
    sql = (
        f"SELECT coalesce(id,''), primary_id, min(time), max(time), count(*), details FROM source_log "
        f"WHERE name IN ({props}) AND details IN ({', '.join(_sql_str(n) for n in names)}) "
        f"AND time>={cutoff_ms} GROUP BY 1,2,6 ORDER BY 4 DESC LIMIT 60;"
    )
    results = _parallel_target_map(targets, lambda t: _psql_on(t, sql, timeout=ALIAS_QUERY_TIMEOUT,
                                                              stmt_timeout_ms=ALIAS_STMT_TIMEOUT_MS))
    this_mac = (get_field(fields, "mac") or "").lower()
    merged = {}
    failed = []
    for box, (out, rc) in results.items():
        if rc != 0:
            _log_lookup(f"identity aliases: query failed on {box} rc={rc}")
            failed.append(box)
            continue
        for line in out.splitlines():
            p = line.split(ROAMING_SEP)
            if len(p) != 6 or not p[1].strip().lstrip("-").isdigit():
                continue
            mac = p[0].strip().lower()
            alias_ip = int_to_ip(p[1].strip())
            k = (mac, alias_ip)
            r = merged.get(k)
            first, last, n = int(p[2]) // 1000, int(p[3]) // 1000, int(p[4])
            if r is None:
                r = merged[k] = {"mac": mac or None, "ip": alias_ip, "count": 0, "first": first, "last": last,
                                 "current": (mac == this_mac and alias_ip == ip), "boxes": [], "names": []}
            r["count"] += n
            r["first"] = min(r["first"], first)
            r["last"] = max(r["last"], last)
            if box not in r["boxes"]:
                r["boxes"].append(box)
            if p[5].strip() not in r["names"]:
                r["names"].append(p[5].strip())
    rows = sorted(merged.values(), key=lambda r: -r["last"])
    for r in rows:
        r["first_display"] = format_epoch(r["first"])
        r["last_display"] = format_epoch(r["last"])
        r["boxes"] = ", ".join(r["boxes"])
        r["names"] = ", ".join(r["names"])
    return rows, sorted(failed), sorted(skipped, key=lambda s: s["box"]), sorted(known_boxes)


def get_last_wlc_read(all_targets):
    """When the wireless plugin last read a controller's client table -- the newest
    `wifi_update_client_table` line in wireless.log on any known box. -> (epoch, box) or (None, None)."""
    cmd = ("f=/usr/local/forescout/log/plugin/wireless/wireless.log; [ -f $f ] && tail -c 300000 $f | "
           "grep -a wifi_update_client_table | tail -1 | cut -d: -f3 | cut -d. -f1")
    best = (None, None)
    for t in all_targets:
        if t == EM_IP:
            out, err, rc = run(["bash", "-c", cmd], timeout=8)
        else:
            out, err, rc = ssh_appliance(t, cmd, timeout=8)
        v = out.strip()
        if rc == 0 and v.isdigit() and (best[0] is None or int(v) > best[0]):
            best = (int(v), t)
    return best


def get_host_ttl_seconds():
    try:
        with open("/usr/local/forescout/etc/local.properties") as f:
            for line in f:
                if line.startswith("purge.host.ttl.sec="):
                    return int(line.strip().split("=", 1)[1])
    except (OSError, ValueError):
        pass
    return None


def location_notes(ip, fields, verdict, aliases, all_targets, alias_failed=(), alias_skipped=()):
    """Plain-language reasons shown under the wired/wireless verdict."""
    notes = []
    if alias_failed:
        notes.append(f"The hostname cross-check did not complete on {', '.join(alias_failed)} "
                     f"(cancelled after {ALIAS_STMT_TIMEOUT_MS // 1000}s) -- the identity list may be incomplete.")
    if alias_skipped:
        notes.append("The hostname cross-check was skipped on "
                     + ", ".join(f"{s['box']} ({s['rows'] / 1e6:.0f}M rows)" for s in alias_skipped)
                     + f" -- its property-change log is too large to search within {ALIAS_STMT_TIMEOUT_MS // 1000}s.")
    now = int(time.time())
    adm_t = get_field_epoch(fields, "adm")
    created = min((get_field_epoch(fields, f) for f in ("mac", "adm", "_times") if get_field_epoch(fields, f)), default=None)
    others = [a for a in aliases if not a["current"]]
    if created and now - created < 3600:
        notes.append(f"This host record is only {dur_short(now - created)} old (admission: "
                     f"{get_field(fields, 'adm') or '?'} at {format_epoch(adm_t or created)})"
                     + (" -- properties are still arriving; look again in a minute." if verdict == "undetermined"
                        else " -- earlier history for this device is under the other identities below." if others
                        else "."))
    if others:
        macs = sorted({a["mac"] for a in others if a["mac"]})
        ttl = get_host_ttl_seconds()
        notes.append(f"The same hostname was seen under {len(others)} other MAC/IP identit{'y' if len(others) == 1 else 'ies'}"
                     + (f" ({', '.join(macs[:4])}{'...' if len(macs) > 4 else ''})" if macs else "")
                     + " -- randomised MAC addresses and/or a record re-created after the host TTL purge"
                     + (f" (hosts offline for more than {ttl // 86400} days are purged here)" if ttl else "") + ".")
    if verdict == "undetermined":
        if len(fields) <= 3:
            notes.append("The managing appliance returned almost nothing for this host yet.")
        else:
            notes.append("No switch port and no wireless-controller data on this host record: it is seen only through "
                         "ARP/DHCP/traffic so far.")
        last, box = get_last_wlc_read(all_targets)
        if last:
            notes.append(f"The wireless plugin last read a controller's client table at {format_epoch(last)} (on {box})"
                         + (" -- AFTER this host appeared, so it is not on a managed controller."
                            if created and last > created + 30 else
                            " -- BEFORE this host appeared; a wireless client shows up only after the next read, retry then."))
    return notes


def dur_short(seconds):
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    return f"{seconds // 3600}h{(seconds % 3600) // 60:02d}m"

def do_roaming(ip, window_str):
    _lookup_log_ctx["active"] = True
    _lookup_log_ctx["tag"] = f"[roaming {ip} {window_str}] "
    window_seconds = parse_window(window_str)
    if window_seconds is None or not (86400 <= window_seconds <= 28 * 86400):
        fail("invalid window -- expected 1d to 28d")
    mode, appliance = get_assigned_to(ip)
    if mode is None:
        fail(f"could not determine managing appliance for {ip}")
    raw, err, rc = (run(["fstool", "hostinfo", ip], timeout=30) if mode == "em"
                    else ssh_appliance(appliance, f"fstool hostinfo {ip}", timeout=30))
    fields = parse_hostinfo_lines(raw)
    cached = alias_cache_read(ip)
    if cached:
        aliases, alias_failed, alias_skipped, known_boxes, age = cached
        identities_source = f"from the IP Lookup {dur_short(age)} ago"
        _log_lookup(f"identity aliases: reused the lookup's {len(aliases)} identit(ies) from {age}s ago")
    else:
        aliases, alias_failed, alias_skipped, known_boxes = get_identity_aliases(
            ip, mode, appliance, fields, window_seconds=window_seconds,
            targets=history_boxes(fields, mode, appliance), probe_targets=get_all_targets())
        alias_cache_write(ip, aliases, alias_failed, alias_skipped, known_boxes)
        identities_source = "fresh search (no recent IP Lookup of this host)"
    data = get_roaming(ip, mode, appliance, window_seconds, aliases=aliases, this_mac=get_field(fields, "mac"),
                       extra_boxes=known_boxes)
    data["incomplete"] = sorted(set(data.get("incomplete", [])) | set(alias_failed))
    data.update({"ip": ip, "window": window_str, "appliance": appliance or "EM", "identities": aliases,
                 "identities_source": identities_source, "skipped": alias_skipped})
    print(json.dumps(data))

def do_matched(ip, window_str):
    window_seconds = parse_window(window_str)
    if window_seconds is None:
        fail("invalid window format -- expected <N>h, <N>d, or <N>w")
    mode, appliance = get_assigned_to(ip)
    if mode is None:
        fail(f"could not determine managing appliance for {ip}")
    ids = get_matched_rule_ids(ip, mode, appliance, window_seconds)
    print(json.dumps({"ip": ip, "window": window_str, "rule_ids": ids}))


def resolve_source_appliance(source, node_map):
    """
    source looks like "dhclass@<node id> [dhclass]" or "sw@... [sw]"
    -- the plugin short-name, an "@" node ID, and the plugin name again in
    brackets. Extracts the node ID and resolves it to the appliance IP via
    the same reg-table node_map used for arp_list -- David's ask: never
    leave a raw node ID unresolved, show both the raw source and the
    decoded appliance for every field, not just arp_list entries.
    """
    m = re.search(r"@(-?\d+)", source or "")
    if not m:
        return None
    return node_map.get(m.group(1))


def do_rawfields(ip):
    """
    The FULL raw `fstool hostinfo` property dump -- every field, not just
    the curated location/policy_history subset `lookup` returns. David's
    explicit ask: the level of detail in the raw file goes well beyond
    what the curated view shows (e.g. dhcp_req_fingerprint's actual
    fingerprint string, its source appliance, and its own timestamp).
    A separate verb rather than folding into `lookup` -- this can run to
    1000+ fields, too much to bundle into every normal lookup.
    """
    mode, appliance = get_assigned_to(ip)
    if mode is None:
        fail(f"could not determine managing appliance for {ip}")

    raw, err, rc = (run(["fstool", "hostinfo", ip], timeout=30) if mode == "em"
                     else ssh_appliance(appliance, f"fstool hostinfo {ip}", timeout=30))
    fields = parse_hostinfo_lines(raw)
    node_map = get_node_map()
    print(json.dumps({
        "ip": ip,
        "field_count": len(fields),
        "fields": [
            {"field": f["field"], "value": f["value"], "source": f["source"],
             "source_appliance": resolve_source_appliance(f["source"], node_map),
             "status": f["status"], "time": format_epoch(f["epoch"])}
            for f in fields
        ],
    }))


def do_hostinfo(ip):
    """The raw `fstool hostinfo <ip>` text, untouched -- what an engineer gets on the CLI, downloaded
    from the Live Analyze tab as a .txt. Nothing parsed, nothing filtered."""
    mode, appliance = get_assigned_to(ip)
    if mode is None:
        fail(f"could not determine managing appliance for {ip}")
    raw, err, rc = (run(["fstool", "hostinfo", ip], timeout=45) if mode == "em"
                    else ssh_appliance(appliance, f"fstool hostinfo {ip}", timeout=45))
    if rc != 0 and not raw.strip():
        fail(f"fstool hostinfo failed on {appliance or 'the EM'}: {(err or raw).strip()[-300:]}")
    # node_id -> registered address, so the app can offer a decoded copy (David 2026-09-18:
    # "sw@8565155208648015208" -> the appliance name or IP); node 0 is the EM itself
    nodes = dict(get_node_map())
    nodes["0"] = f"EM({EM_IP})"
    print(json.dumps({
        "ip": ip, "appliance": appliance or "EM", "field_count": len(parse_hostinfo_lines(raw)),
        "generated": format_epoch(int(time.time())), "text": raw, "nodes": nodes,
    }))


def do_policytree():
    print(json.dumps(build_policy_tree()))


def do_lastchecked(ip):
    mode, appliance = get_assigned_to(ip)
    if mode is None:
        fail(f"could not determine managing appliance for {ip}")
    print(json.dumps({"ip": ip, **get_last_checked_rules(ip, mode, appliance)}))


def do_arplist(ip):
    """
    Just the ARP decode table -- backs the UI's own auto-refresh poll on
    that table, so a periodic check doesn't re-fetch the full lookup
    payload (policy history, raw field count, debug targets, etc).
    Re-pulls hostinfo independently rather than sharing state with
    do_lookup, matching the same per-verb pattern already used by
    do_debugset/do_history.
    """
    mode, appliance = get_assigned_to(ip)
    if mode is None:
        fail(f"could not determine managing appliance for {ip}")
    raw, err, rc = (run(["fstool", "hostinfo", ip], timeout=30) if mode == "em"
                     else ssh_appliance(appliance, f"fstool hostinfo {ip}", timeout=30))
    fields = parse_hostinfo_lines(raw)
    node_map = get_node_map()
    arp_resolved = format_epoch(get_field_epoch(fields, "arp_list"))
    mac_resolved = format_epoch(get_field_epoch(fields, "mac"))
    arp_list = decode_arp_list(get_field(fields, "arp_list") or "", node_map, arp_resolved, mac_resolved)
    print(json.dumps({"ip": ip, "arp_list": arp_list}))


# Was IP-only (r"^([\d.]+): Done in") -- real bug found live, 2026-08-28, on a customer
# environment whose appliances are registered by DNS name, not IP: `fstool
# oneach` echoes back whatever identifier it targeted (a hostname like "belfscout01" there,
# not an IP), so the old pattern silently matched none of them -- every DNS-named appliance
# showed "offline" in the Appliances tab even though `fstool oneach` reached it fine, and
# get_all_targets() (same regex, used far more broadly -- debug-target selection, plugin
# detection) silently excluded every one of them too. That's the real root cause behind
# "fails to collect host data from the appliances" for DNS-named environments -- distinct
# from (and in addition to) the ssh_appliance/_resolve_target_host fix. Now matches any
# non-whitespace token before ": Done in", IP or hostname alike.
APPLIANCE_ONLINE_RE = re.compile(r"^([^\s:]+): Done in")


def do_appliances():
    """
    The EM itself, plus every appliance its own reg table knows about
    (get_node_map), with live online/offline status for the managed
    appliances from `fstool oneach -c -t 10 echo ok` -- confirmed live:
    a reachable appliance reports "<ip>: Done in Ns", an unreachable one
    reports "<ip>: Timeout" then "<ip>: Skipped." (this environment
    genuinely has two of the latter -- confirmed not
    a bug, they just don't respond). `oneach` only ever targets the
    managed appliances, never the EM itself, so the EM is listed
    separately and always reported online -- if this code is running,
    the EM obviously is.
    """
    addresses = sorted(set(get_node_map().values()))
    out, err, rc = run(["fstool", "oneach", "-c", "-t", "10", "echo", "ok"], timeout=30)
    online = set(m.group(1) for m in (APPLIANCE_ONLINE_RE.match(line.strip()) for line in out.splitlines()) if m)
    appliances = [{"address": EM_IP, "online": True, "is_em": True}]
    appliances += [{"address": a, "online": a in online, "is_em": False} for a in addresses]
    print(json.dumps({"appliances": appliances}))


# ---------------------------------------------------------------------
# Live Analyze tab (High Admission Root-Cause Tracing) -- runs
# high-admission-trace.sh against a live target (or a bundle already
# centralized on this EM), lists a target's installed plugins for the
# tab's own compact debug controls, and zips up a plugin's raw log files
# for a given start:end window once a debug capture is done.
# ---------------------------------------------------------------------
HAT_SCRIPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "high-admission-trace.sh")
PLUGIN_LOG_DIR = "/usr/local/forescout/log/plugin"


def _read_hat_script():
    """Read fresh on every call, not cached -- a Deploy.sh redeploy that ships a newer
    high-admission-trace.sh takes effect immediately, no restart needed (this whole script
    re-execs from scratch on every SSH invocation anyway)."""
    if not os.path.isfile(HAT_SCRIPT_PATH):
        fail(f"{HAT_SCRIPT_PATH} not found on this EM -- redeploy this app to install it.")
    with open(HAT_SCRIPT_PATH) as f:
        return f.read()


def do_pluginlist(target):
    """Installed plugins for `target` alone, no host lookup involved -- drives the Live Analyze
    tab's own plugin checklist/debug controls, which are addressed by target the same way the
    Debug panel already is (see get_installed_plugins/do_debugsetappliance)."""
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    print(json.dumps({"target": target, "plugins": sorted(get_installed_plugins(mode, appliance))}))


def do_databaselist(target):
    """Significant DB tables (fstool db diskspace) for `target` alone -- drives the Estate panel's
    per-box DB-table selector (David 2026-10-09), same target-addressed pattern as do_pluginlist.
    get_databases returns [{"name","size"}, ...] in fstool's own size-ranked order."""
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    tables = get_databases(mode, None if mode == "em" else appliance)
    print(json.dumps({"target": target, "databases": tables}))


ANALYZE_WINDOW_RE = r"\d{1,5}[smhd]"


def do_analyzeadm(target, bundle_path, window, switch_filter, top_n, spike_n, stale_days):
    """
    Runs high-admission-trace.sh's `analyze` mode. Two shapes: live
    against `target` (the EM or a managed appliance -- resolve_target),
    or against a bundle already centralized on this EM's own
    /shared/shared/case tree (bundle_path, same whitelist as
    do_techsupport_download/_cleanup -- a bundle only ever lives on the
    EM that built it, so `target` there is informational only, naming
    where it came from, not where to run the analysis).

    The script's own text is piped in over stdin as `bash -s -- analyze
    ...` rather than deployed onto every managed appliance individually
    -- ssh_appliance forwards stdin straight through to the remote
    command (see its docstring), so one canonical file (installed by
    Deploy.sh next to this wrapper) serves every target with nothing to
    maintain per-appliance.
    """
    script_text = _read_hat_script()

    if bundle_path:
        if not _is_safe_analyze_bundle_path(bundle_path):
            fail(f"'{bundle_path}' is not a known tech-support bundle path.")
        if not os.path.isfile(bundle_path):
            fail(f"'{bundle_path}' does not exist on this EM.")
        mode, appliance = "em", None
    else:
        mode, appliance = resolve_target(target)
        if mode is None:
            fail(f"'{target}' is not a known EM or managed appliance")

    args = ["analyze"]
    if bundle_path:
        args += ["-b", bundle_path]
    args += ["-w", window]
    if switch_filter:
        args += ["-k", switch_filter]
    args += ["-n", str(top_n), "-s", str(spike_n), "-a", str(stale_days)]

    # A real bundle analysis (unpack + every awk pass) measured ~110s
    # against a real 867MB customer bundle -- 1200s leaves generous headroom
    # for a much bigger one; app.py's caller runs this in a background
    # thread and polls, never blocking a request on it, same pattern as
    # run_show_errors/tech-support builds.
    if mode == "em":
        out, err, rc = run(["timeout", str(HAT_BOX_TIMEOUT_ADM), "bash", "-s", "--", *args], timeout=1200, input=script_text)
    else:
        remote_cmd = f"timeout {HAT_BOX_TIMEOUT_ADM} bash -s -- " + " ".join(shlex.quote(a) for a in args)
        out, err, rc = ssh_appliance(appliance, remote_cmd, timeout=1200, input=script_text)

    if rc == 124:
        fail(f"analyze ran longer than {HAT_BOX_TIMEOUT_ADM // 60} min on {target} and was stopped there -- try a shorter window.")
    if rc != 0:
        fail((err or out or f"analyze exited {rc}").strip()[-4000:])
    print(json.dumps({"target": target, "bundle": bundle_path, "output": out}))


# "plugin@<node id>" in tap's "raised by" output -- node ids decoded on the EM, which alone has
# the reg table (an appliance running the script can only print the raw id).
TAP_NODE_REF_RE = re.compile(r"@(-?\d+)\b")

# The script runs under `timeout` ON the box, a little inside this side's own wait: when this
# side gives up, the remote bash/awk/grep are stopped too instead of carrying on reading logs on
# a busy appliance (seen 2026-10-01: a tap run timed out here at 900 s and kept going there).
HAT_BOX_TIMEOUT_TAP = 870
HAT_BOX_TIMEOUT_ADM = 1170


def do_analyzetap(target, window, top_n, history_days):
    """
    Runs high-admission-trace.sh's `tap` mode live against `target` (the EM or a managed
    appliance): which endpoints keep that box in Admission TAP control -- TAP on/off history,
    what pushed it in, admissions accepted vs ignored by type, and the hosts behind them from
    the DHCP Classifier's learn callbacks. Same stdin-piped script as analyzeadm, nothing
    deployed per appliance. The appliance only knows node ids, so every "plugin@<node id>" in
    the output is rewritten here to that node's registered name (node 0 = this EM, the same
    convention do_hostinfo's decoded copy uses).
    """
    script_text = _read_hat_script()
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")

    args = ["tap", "-w", window, "-n", str(top_n), "-D", str(history_days)]
    # tap reads today.log plus up to -D gzipped daily stats files -- a few seconds to a couple
    # of minutes on a busy appliance; app.py runs this in a background thread and polls.
    if mode == "em":
        out, err, rc = run(["timeout", str(HAT_BOX_TIMEOUT_TAP), "bash", "-s", "--", *args], timeout=900, input=script_text)
    else:
        remote_cmd = f"timeout {HAT_BOX_TIMEOUT_TAP} bash -s -- " + " ".join(shlex.quote(a) for a in args)
        out, err, rc = ssh_appliance(appliance, remote_cmd, timeout=900, input=script_text)
    if rc == 124:
        fail(f"TAP endpoints ran longer than {HAT_BOX_TIMEOUT_TAP // 60} min on {target} and was stopped there -- "
             "try a shorter window or fewer history days.")
    if rc != 0:
        fail((err or out or f"tap exited {rc}").strip()[-4000:])

    nodes = dict(get_node_map())
    nodes["0"] = f"EM({EM_IP})"
    out = TAP_NODE_REF_RE.sub(lambda m: "@" + nodes.get(m.group(1), m.group(1)), out)
    print(json.dumps({"target": target, "output": out}))


# ---------------------------------------------------------------------
# Database check (Appliances tab, David 2026-10-01): every box's table list with sizes, straight
# from the Postgres catalogue -- no table scan, nothing written. app.py compares the boxes against
# each other (a table most peers have but one box lacks; a table far bigger than its peers'). Found
# from a customer case: one appliance had no source_log at all (`relation "source_log" does not
# exist`), which silently emptied roaming history and the identity cross-check for its hosts.
# ---------------------------------------------------------------------
# one statement: `psql -c` with two only prints the last result
DB_CATALOG_SQL = (
    "SELECT '__db__', current_database() UNION ALL "
    "SELECT c.relname, pg_total_relation_size(c.oid)::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p');"
)


def _db_tables(target):
    """{"ok", "error", "database", "tables": {name: bytes}} for one box (EM or appliance)."""
    if target == EM_IP:
        out, err, rc = run(["env", "PGOPTIONS=-c statement_timeout=25000",
                            "psql", "-t", "-A", "-F", "|", "-c", DB_CATALOG_SQL], timeout=30)
    else:
        out, err, rc = ssh_appliance(target, f"PGOPTIONS='-c statement_timeout=25000' "
                                             f"psql -t -A -F '|' -c \"{DB_CATALOG_SQL}\"", timeout=30)
    if rc != 0:
        why = "\n".join(l for l in (err or out or "").splitlines() if "Permanently added" not in l).strip()
        return {"ok": False, "error": (why or f"psql exited {rc}")[-300:], "database": None, "tables": {}}
    tables, database = {}, None
    for line in out.splitlines():
        name, _, size = line.partition("|")
        if name == "__db__":
            database = size.strip()
        elif name.strip() and size.strip().isdigit():
            tables[name.strip()] = int(size.strip())
    if not tables:
        return {"ok": False, "error": "the database answered but listed no tables", "database": database, "tables": {}}
    return {"ok": True, "error": None, "database": database, "tables": tables}


def do_dbcheck():
    """Every box's table list + sizes (see DB_CATALOG_SQL): the EM and every online appliance in
    parallel; offline appliances listed, not queried."""
    addresses = sorted(set(get_node_map().values()))
    targets = get_all_targets()
    results = _parallel_target_map(targets, _db_tables)
    print(json.dumps({
        "em": EM_IP, "generated": format_epoch(int(time.time())),
        "boxes": [{"target": t, "is_em": t == EM_IP, **results[t]} for t in targets],
        "offline": [a for a in addresses if a not in targets],
    }))


LICENSE_CACHE_DIR = "/usr/local/forescout/etc/modules/cache"
CHECK_LICENSE_RE = re.compile(
    r"^(?:License|Module)(?: License)? (Label|Unique Name|Status|Start date|Expiration Time|Expired At|Type|Capacity): (.*)$"
)


def _parse_check_license(text):
    """fstool check_license's per-licence blocks -> {unique name: {label, status, type, start, expires}}.
    Flexx prints "License <field>:", per-appliance mode "Module <field>:" / "Module License <field>:";
    a block starts at its Label line and is keyed by the Unique Name line after it."""
    found, cur = {}, None
    for line in text.splitlines():
        m = CHECK_LICENSE_RE.match(line.strip())
        if not m:
            continue
        field, value = m.group(1), m.group(2).strip()
        if field == "Label":
            cur = {"label": value}
        elif cur is None:
            continue
        elif field == "Unique Name":
            found[value] = cur
        elif field in ("Expiration Time", "Expired At"):
            cur["expires"] = value
        else:
            cur[{"Start date": "start"}.get(field, field.lower())] = value
    return found


def _license_cache_entry(path):
    """One etc/modules/cache/<licence>.xml (FSModulesStatusManager's cache of the licence status the
    Console shows): capacity from MODULE_LICENSE/LIMITS (max_hosts, -1 = unlimited), the raw
    counters from COUNT_DATA/HOST_COUNT. No COUNT_DATA = no count has come back for that licence
    (the Console shows "Loading"). Which counter is the "used" figure is decided by
    _license_used(), which needs the licensing mode."""
    name = os.path.basename(path)[:-4]
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as e:
        return {"name": name, "error": f"could not read {os.path.basename(path)}: {e}"}
    lic = root.find("MODULE_LICENSE")
    limits = lic.find("LIMITS") if lic is not None else None
    capacity, expires = None, None
    if limits is not None:
        values = [l.get("value") for l in limits.findall("LIMIT") if l.get("license_limit_id") == "max_hosts"]
        if values and values[0].lstrip("-").isdigit():
            capacity = int(values[0])
        exp = limits.get("expiration_time", "")
        if exp.isdigit() and int(exp) > 0:
            expires = format_epoch(int(exp) // 1000)
    counters, counted_at = None, None
    count = root.find("COUNT_DATA")
    if count is not None:
        counters = {h.get("limit_calculator_id"): int(h.get("count"))
                    for h in count.findall("HOST_COUNT") if (h.get("count") or "").isdigit()}
        last = count.get("last_time", "")
        if last.isdigit() and int(last) > 0:
            counted_at = format_epoch(int(last) // 1000)
    return {
        "name": root.get("module_name") or name, "state": root.get("type"),
        "term": lic.get("term") if lic is not None else None,
        "capacity": capacity, "expires": expires, "counters": counters, "counted_at": counted_at,
    }


SUB_SCOPING_TOTAL = "sub-scoping-total"


def _license_used(counters, sub_scoping, rule_names):
    """(used, basis, by_policy, extras) the way the Console picks it (FSModulesGUIHelper
    .getLimitCalculatorID): with sub-scoping on (Flexx + module.sub.scoping.enabled, default true)
    eyeControl and every eyeExtend module count sub-scoping-total -- hosts in scope of the
    policies that use the module, one sub-scoping-<policy id> counter per policy (the id is the
    nprules.xml RULE ID). Otherwise the licence form's own counter: total_hosts, or recover's
    recover_total_hosts. Anything else (recover's failover/HA hosts) comes back as extras."""
    if not counters:
        return None, None, [], {}
    by_policy = []
    for key, n in counters.items():
        if key.startswith("sub-scoping-") and key != SUB_SCOPING_TOTAL:
            rid = key[len("sub-scoping-"):]
            by_policy.append({"policy": rule_names.get(rid) or f"policy {rid} (no longer in nprules.xml)", "count": n})
    by_policy.sort(key=lambda r: (-r["count"], r["policy"]))
    plain = {k: v for k, v in counters.items() if not k.startswith("sub-scoping-")}
    if sub_scoping and SUB_SCOPING_TOTAL in counters:
        return counters[SUB_SCOPING_TOTAL], "hosts in scope of the policies using it", by_policy, plain
    main = [k for k in plain if k == "total_hosts" or k.endswith("_total_hosts")]
    if len(main) == 1:
        return plain[main[0]], "all hosts", by_policy, {k: v for k, v in plain.items() if k != main[0]}
    if len(plain) == 1:
        key = next(iter(plain))
        return plain[key], key, by_policy, {}
    return None, None, by_policy, plain


def do_licenseusage():
    """Live Analyze tab's License Usage -- David's ask, 2026-10-19: every licence's capacity and how
    much of it is used, eyeExtend modules included. No fstool verb prints per-module usage
    (check_license = capacity only), so the numbers come from the Console's own source, the module
    status cache; check_license supplies the labels, status and dates. Read-only, EM only (the
    licences live here, not on the appliances)."""
    mode_out, _, _ = run(["fstool", "get_licensing_mode"], timeout=30)
    mode = {"cl": "Flexx", "pal": "Per-appliance"}.get(mode_out.strip(), mode_out.strip() or None)
    prop_out, _, _ = run(["fstool", "get_property", "module.sub.scoping.enabled"], timeout=30)
    sub_scoping = mode == "Flexx" and prop_out.strip().partition("=")[2].strip().lower() != "false"
    check_out, check_err, check_rc = run(["fstool", "check_license"], timeout=120)
    labels = _parse_check_license(check_out)
    if not os.path.isdir(LICENSE_CACHE_DIR):
        fail(f"{LICENSE_CACHE_DIR} does not exist on this EM, so there are no licence counts to read. "
             f"fstool check_license said: {(check_out or check_err).strip()[:3000]}")
    try:
        rule_names = {rid: r["name"] for rid, r in _parse_nprules().items()}
    except (ET.ParseError, OSError):
        rule_names = {}
    licences = []
    for f in sorted(os.listdir(LICENSE_CACHE_DIR)):
        if not f.endswith(".xml"):
            continue
        entry = _license_cache_entry(os.path.join(LICENSE_CACHE_DIR, f))
        entry.update({k: v for k, v in labels.get(entry["name"], {}).items() if k != "capacity"})
        used, basis, by_policy, extras = _license_used(entry.get("counters"), sub_scoping, rule_names)
        entry.update({"used": used, "basis": basis, "by_policy": by_policy, "extras": extras})
        entry.pop("counters", None)
        licences.append(entry)
    print(json.dumps({
        "em": EM_IP, "generated": format_epoch(int(time.time())), "mode": mode, "sub_scoping": sub_scoping,
        "licences": licences,
        "check_license": (check_out if check_rc == 0 else (check_out + check_err)).strip(),
    }))


CORRELATE_SCRIPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bundle-correlate.py")
MAX_CORRELATE_BUNDLES = 8


def do_bundlecorrelate(paths, gap, context, top_n):
    """
    Upload & Review Bundle tab's "Correlate" -- David's ask, 2026-09-17:
    analyse several tech-support bundles together offline (an EM bundle
    plus its appliance bundle(s)), clocks aligned, to pull out what ties
    the systems together -- first target, an appliance that keeps
    dropping off its EM. bundle-correlate.py does the work; it streams
    each archive once and never unpacks to disk, so unlike analyzeadm
    there is no /tmp extraction to clean up. Runs on this EM only (the
    bundles live here), so it is executed as a file, not piped to a
    managed appliance the way high-admission-trace.sh is. Same three-source
    path whitelist as analyzeadm.
    """
    if not os.path.isfile(CORRELATE_SCRIPT_PATH):
        fail(f"{CORRELATE_SCRIPT_PATH} not found on this EM -- redeploy this app to install it.")
    if not 1 <= len(paths) <= MAX_CORRELATE_BUNDLES or len(set(paths)) != len(paths):
        fail(f"Give 1 to {MAX_CORRELATE_BUNDLES} different bundles.")
    for path in paths:
        if not _is_safe_analyze_bundle_path(path):
            fail(f"'{path}' is not a known tech-support bundle path.")
        if not os.path.isfile(path):
            fail(f"'{path}' does not exist on this EM.")
    # Measured: ~25s for a 145MB EM+appliance pair of trace/stats data;
    # 3600s leaves room for several full-size customer bundles. app.py's
    # caller runs this in a background thread and polls.
    out, err, rc = run(
        [sys.executable, CORRELATE_SCRIPT_PATH, "--json", "-g", str(gap), "-c", str(context), "-n", str(top_n), *paths],
        timeout=3600,
    )
    if rc != 0:
        fail((err or out or f"bundle-correlate exited {rc}").strip()[-4000:])
    try:
        result = json.loads(out)
    except json.JSONDecodeError:
        fail(f"bundle-correlate returned something unexpected: {out[:300]}")
    print(json.dumps(result))


ROAM_KEY_RE = r"(?:[0-9a-fA-F]{12}|(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}|\d{1,3}(?:\.\d{1,3}){3})"


def do_bundleroam(path, key):
    """Upload & Review view's Roaming box -- where one device (MAC or IP) was seen connected, from
    the bundle's own logs (bundle-correlate.py --roaming). Same path whitelist as analyzeadm."""
    if not os.path.isfile(CORRELATE_SCRIPT_PATH):
        fail(f"{CORRELATE_SCRIPT_PATH} not found on this EM -- redeploy this app to install it.")
    if not _is_safe_analyze_bundle_path(path):
        fail(f"'{path}' is not a known tech-support bundle path.")
    if not os.path.isfile(path):
        fail(f"'{path}' does not exist on this EM.")
    out, err, rc = run([sys.executable, CORRELATE_SCRIPT_PATH, "--roaming", key, path], timeout=1800)
    if rc != 0:
        fail((err or out or f"bundle-correlate exited {rc}").strip()[-2000:])
    try:
        result = json.loads(out)
    except json.JSONDecodeError:
        fail(f"bundle-correlate returned something unexpected: {out[:300]}")
    if "error" in result:
        fail(result["error"])
    print(json.dumps(result))


RADIUS_SCRIPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "radius-analyze.py")
RADIUS_MAX_UPLOAD = 200 * 1024 * 1024


def _read_radius_script():
    if not os.path.isfile(RADIUS_SCRIPT_PATH):
        fail(f"{RADIUS_SCRIPT_PATH} not found on this EM -- redeploy this app to install it.")
    with open(RADIUS_SCRIPT_PATH) as f:
        return f.read()


def _emit_radius_result(out, err, rc, what):
    if rc != 0:
        fail((err or out or f"radius-analyze exited {rc}").strip()[-3000:])
    try:
        result = json.loads(out)
    except json.JSONDecodeError:
        fail(f"radius-analyze returned something unexpected ({what}): {out[:300]}")
    print(json.dumps(result))


def do_radiuslive(target, start_epoch, end_epoch):
    """
    RADIUS log analysis of a live box (David, 2026-09-22: "bake in a Radius log
    analysis") -- radius-analyze.py reads that box's own
    /usr/local/forescout/log/plugin/dot1x/radiusd*.log for the window and returns
    ranked findings. The script runs WHERE THE LOG IS: on the EM as a file, on an
    appliance by piping its text over stdin (`python3 - --live ...`, the same
    trick high-admission-trace.sh uses with `bash -s`) -- a live radiusd.log is
    tens of MB and stays put; only the report comes back.
    """
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    if not (isinstance(start_epoch, int) and isinstance(end_epoch, int) and 0 < start_epoch < end_epoch):
        fail("invalid time window")
    args = ["--live", "--json", "--since", str(start_epoch), "--until", str(end_epoch)]
    if mode == "em":
        out, err, rc = run([sys.executable, RADIUS_SCRIPT_PATH, *args], timeout=900)
    else:
        remote_cmd = "python3 - " + " ".join(shlex.quote(a) for a in args)
        out, err, rc = ssh_appliance(appliance, remote_cmd, timeout=900, input=_read_radius_script())
        if rc != 0 and _appliance_lacks_python3(rc, err):
            out, err, rc = _radiuslive_streamed(appliance, start_epoch, end_epoch)
    _emit_radius_result(out, err, rc, target)


def _appliance_lacks_python3(rc, err):
    """True when the `python3 -` attempt failed because the appliance has no usable
    python3: not installed at all (an 8.x CentOS 7 appliance -- shell exit 127,
    "command not found") or one too old to parse the analyser (SyntaxError)."""
    e = err or ""
    return rc == 127 or "command not found" in e or "No such file or directory" in e or "SyntaxError" in e


# The same files radius-analyze.py's live_files() reads on the box itself; plain sh
# so an appliance without python3 can serve them (gzip'd rotations are inflated
# there, since stdin is text). Files whose mtime predates the window are skipped
# before they cross the wire; the analyser's --since/--until trims per line.
_RADIUS_STREAM_CMD = (
    "for f in /usr/local/forescout/log/plugin/dot1x/radiusd*.log "
    "/usr/local/forescout/log/plugin/dot1x/radius.log* "
    "/usr/local/forescout/plugin/dot1x/fs_radius/var/log/radius/radius.log*; do "
    "[ -f \"$f\" ] || continue; m=$(stat -c %Y \"$f\" 2>/dev/null || echo 0); "
    "[ \"$m\" -ge {since} ] || continue; "
    "case \"$f\" in *.gz) gzip -dc \"$f\";; *) cat \"$f\";; esac; done"
)


def _radiuslive_streamed(appliance, start_epoch, end_epoch):
    """Live RADIUS analysis of an appliance that has no python3 (8.x, CentOS 7):
    stream its radiusd logs back over the EM's existing root trust and run
    radius-analyze.py here, on whichever interpreter runs this wrapper (the EM's
    own or the bundled runtime). David, 2026-10-13: the package must be
    self-contained, nothing installed on the boxes -- so the appliance side is
    the shell it already has. Costs the log transfer (tens of MB at most) instead
    of a few KB of report; same window, same findings."""
    text, err, rc = ssh_appliance(appliance, _RADIUS_STREAM_CMD.format(since=int(start_epoch)), timeout=900)
    if rc != 0:
        return "", f"could not read the appliance's RADIUS logs over ssh (no python3 there either): {(err or '').strip()[-1500:]}", rc
    if not os.path.isfile(RADIUS_SCRIPT_PATH):
        fail(f"{RADIUS_SCRIPT_PATH} not found on this EM -- redeploy this app to install it.")
    args = ["--file", "-", "--json", "--since", str(start_epoch), "--until", str(end_epoch)]
    return run([sys.executable, RADIUS_SCRIPT_PATH, *args], timeout=900, input=text)


def do_radiusbundle(path):
    """RADIUS log analysis of a tech-support bundle on this EM (radius-analyze.py --bundle: streamed, nothing unpacked)."""
    if not _is_safe_analyze_bundle_path(path):
        fail(f"'{path}' is not a known tech-support bundle path.")
    if not os.path.isfile(path):
        fail(f"'{path}' does not exist on this EM.")
    out, err, rc = run([sys.executable, RADIUS_SCRIPT_PATH, "--bundle", path, "--json"], timeout=1800)
    _emit_radius_result(out, err, rc, os.path.basename(path))


def do_radiusfile():
    """RADIUS log analysis of a log a user uploaded or pasted -- the text arrives on this
    verb's stdin (no size-limited argument, no file left on the EM) and goes straight
    to radius-analyze.py --file -."""
    data = sys.stdin.buffer.read(RADIUS_MAX_UPLOAD + 1)
    if len(data) > RADIUS_MAX_UPLOAD:
        fail(f"log is larger than {RADIUS_MAX_UPLOAD // (1024 * 1024)} MB -- analyse it from a tech-support bundle or live instead")
    if not data.strip():
        fail("the log is empty")
    out, err, rc = run([sys.executable, RADIUS_SCRIPT_PATH, "--file", "-", "--json"], timeout=900,
                       input=data.decode("utf-8", "replace"))
    _emit_radius_result(out, err, rc, "uploaded log")


PLUGIN_NAME_ONLY_RE = r"[a-z][a-z0-9_]{1,40}"


def do_pluginlogszip(target, plugins_csv, start_epoch, end_epoch):
    """
    Streams a tar.gz (raw bytes, same BEGIN-BINARY convention as
    do_techsupport_download) of every file under each named plugin's own
    /usr/local/forescout/log/plugin/<plugin>/ directory modified within
    [start_epoch, end_epoch] -- the Live Analyze tab's "download the raw
    logs for the debug window just captured" button. Every plugin name is
    checked against this target's own real installed set first (same
    defense-in-depth pattern as do_debugsetappliance), and built/streamed
    entirely on the target side (`find | tar --null -T - -czf -`, piped
    straight through ssh_appliance's stdout for an appliance target) so a
    multi-hundred-MB log directory never has to be pulled into this
    process's own memory first.
    """
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    plugins = [p for p in plugins_csv.split(",") if p]
    if not plugins:
        fail("no plugins given")
    installed = get_installed_plugins(mode, appliance)
    for p in plugins:
        if p not in installed:
            fail(f"'{p}' is not an installed plugin on {target}")
    if not (isinstance(start_epoch, int) and isinstance(end_epoch, int) and 0 < start_epoch < end_epoch):
        fail("invalid time window")

    # A real .zip, not a .tar.gz -- David's ask was specifically "a zip
    # file", and it opens natively on Windows without needing 7-zip.
    # zip's own `-@` reads one filename per line from stdin and streams
    # the archive to stdout via `-` as the destination -- no temp file on
    # either end. Plain newline-delimited (not find -print0/xargs -0)
    # since zip's `-@` has no null-delimited mode; acceptable here, real
    # Forescout plugin log filenames don't contain spaces or newlines.
    dirs = " ".join(shlex.quote(f"{PLUGIN_LOG_DIR}/{p}") for p in plugins)
    cmd = (
        f"find {dirs} -type f -newermt @{start_epoch} ! -newermt @{end_epoch} 2>/dev/null "
        f"| zip -q -@ - 2>/dev/null"
    )
    if mode == "em":
        proc = subprocess.Popen(["bash", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    else:
        resolved = _resolve_target_host(appliance)
        proc = subprocess.Popen(
            ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "ConnectTimeout=10", f"root@{resolved}", cmd],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
    sys.stdout.write("BEGIN-BINARY\n")
    sys.stdout.flush()
    shutil.copyfileobj(proc.stdout, sys.stdout.buffer)
    sys.stdout.buffer.flush()
    proc.wait()


def _latest_snapshot_dir(mode, appliance):
    cmd = "ls -dt /tmp/snapshot.*/ 2>/dev/null | head -1"
    out, err, rc = (run(["bash", "-c", cmd], timeout=15) if mode == "em"
                     else ssh_appliance(appliance, cmd, timeout=15))
    line = out.strip().splitlines()[0].rstrip("/") if out.strip() else None
    return line


def _read_remote_file(mode, appliance, path):
    cmd = f"cat {path} 2>/dev/null"
    out, err, rc = (run(["bash", "-c", cmd], timeout=15) if mode == "em"
                     else ssh_appliance(appliance, cmd, timeout=15))
    return out.strip()


DIAG_CONTAINER_RE = re.compile(r'<div class="container">(.*)</div>\s*</body>', re.S)
DIAG_H2_ID_RE = re.compile(r'<h2 id="[^"]*">')
DIAG_LINK_RE = re.compile(r"<a\b[^>]*>(.*?)</a>", re.S | re.I)
DIAG_MARKER_RE = re.compile(r"##FSTOOL-DIAG-FILE##([^#\n]+)##\n?")


def _extract_html_fragment(html_text):
    """
    fstool's own per-topic .html reports (diag/*.html, errors/<category>/
    summary.html) are already clean semantic HTML -- one <div class=
    "container"> holding h2 section headings, explanatory <p> notes, and
    real <table class="table table-bordered"> markup, no external CSS/JS
    dependencies. Pulling that div's inner content straight out and
    dropping it into the app's own page (its table/th/td CSS applies
    globally by element, not by class, so it inherits the dark theme
    automatically) beats re-parsing the boxed-ASCII .txt sibling by hand
    -- confirmed live these come in pairs for every diag/*.txt file, and
    the .html is the tool's own rendering, not a guess at one. Strips the
    per-file h2 id="..." slugs since dozens of these get embedded on one
    page and duplicate ids are otherwise unavoidable. Also strips any
    <a>...</a> hyperlinks fstool's own renderer emits (e.g. local
    filesystem paths, internal anchors) -- David's ask, they point
    nowhere useful once pulled out of the appliance's own filesystem
    context, so the wrapper is dropped but the link's own text stays.
    """
    if not html_text:
        return None
    m = DIAG_CONTAINER_RE.search(html_text)
    if not m:
        return None
    fragment = DIAG_H2_ID_RE.sub("<h2>", m.group(1))
    fragment = DIAG_LINK_RE.sub(r"\1", fragment)
    return fragment.strip() or None


SNAPSHOT_STORED_RE = re.compile(r"Snapshot stored at (\S+)")


def do_run_show_errors(target, duration):
    """
    Runs `fstool tech-support -t <duration> --review --show-errors` on
    the target -- confirmed live this is a real, unscoped (no -p) full-
    category snapshot, not a quick check: it runs for several minutes
    and, for "Collecting Java processes stack traces" specifically,
    spawns one worker per running JVM on the box. The caller (app.py)
    runs this in a background thread and polls rather than blocking a
    request on it.

    Confirmed live the tool prints "Snapshot stored at <path>" and its
    own "Errors Summary Table" at the very end -- parsed directly from
    that output rather than guessed (a "newest /tmp/snapshot.*" heuristic
    would be fragile if something else on the box happens to create one
    at the same time). Reads the top-level errors/summary.txt (the same
    overview table -- no .html sibling exists for this one, confirmed
    live) plus every errors/<category>/summary.html for detail (e.g.
    "local-patches/summary.html" behind "Detected 22 local patches"),
    plus every diag/*.txt file's .html sibling (diag/cpu.txt ->
    diag/cpu.html, etc) -- confirmed live every diag/*.txt has one.
    Diag files are read in one batched remote command (not one `cat` per
    file) since a real run has 30+ of them and each remote call is its
    own SSH round-trip when the target is an appliance, not the EM.

    Deletes the snapshot directory afterwards (confirmed live: a single
    run was 80MB) -- unlike the tech-support-bundle/historical-window
    verbs, which deliberately leave their .tgz for manual retrieval, this
    one exists purely for the live on-screen review; nothing here is
    meant to be picked up later, so nothing is worth leaving behind.
    """
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")

    cmd = f"fstool tech-support -t {duration} --review --show-errors"
    out, err, rc = (run(["bash", "-c", cmd], timeout=1200) if mode == "em"
                     else ssh_appliance(appliance, cmd, timeout=1200))
    text = out + err

    m = SNAPSHOT_STORED_RE.search(text)
    snapshot_dir = m.group(1) if m else _latest_snapshot_dir(mode, appliance)

    overview = None
    categories = []
    diag_files = []
    if snapshot_dir:
        overview = _read_remote_file(mode, appliance, f"{snapshot_dir}/errors/summary.txt") or None

        list_cmd = f"find {snapshot_dir}/errors -mindepth 2 -maxdepth 2 -name summary.html 2>/dev/null"
        lout, lerr, lrc = (run(["bash", "-c", list_cmd], timeout=15) if mode == "em"
                            else ssh_appliance(appliance, list_cmd, timeout=15))
        for path in lout.splitlines():
            path = path.strip()
            if not path:
                continue
            category = path.split("/")[-2]
            categories.append({
                "category": category,
                "html": _extract_html_fragment(_read_remote_file(mode, appliance, path)),
            })

        diag_list_cmd = f"find {snapshot_dir}/diag -maxdepth 1 -name '*.txt' 2>/dev/null | sort"
        dlout, dlerr, dlrc = (run(["bash", "-c", diag_list_cmd], timeout=15) if mode == "em"
                                else ssh_appliance(appliance, diag_list_cmd, timeout=15))
        diag_names = [os.path.basename(p.strip())[:-4] for p in dlout.splitlines() if p.strip()]
        if diag_names:
            batch_cmd = "; ".join(
                f'echo "##FSTOOL-DIAG-FILE##{name}##"; cat "{snapshot_dir}/diag/{name}.html" 2>/dev/null'
                for name in diag_names
            )
            bout, berr, brc = (run(["bash", "-c", batch_cmd], timeout=30) if mode == "em"
                                else ssh_appliance(appliance, batch_cmd, timeout=30))
            chunks = DIAG_MARKER_RE.split(bout)[1:]
            for name, content in zip(chunks[0::2], chunks[1::2]):
                frag = _extract_html_fragment(content)
                if frag:
                    diag_files.append({"filename": name + ".txt", "html": frag})

        # Lock file is "<dir>/.snapshot....lock" (dot-prefixed hidden
        # file), not "<dir>.lock" -- confirmed live in the same /tmp
        # listing that showed the snapshot dir itself.
        cleanup_cmd = f'D="{snapshot_dir}"; rm -rf "$D" "$(dirname "$D")/.$(basename "$D").lock" 2>/dev/null'
        if mode == "em":
            run(["bash", "-c", cleanup_cmd], timeout=30)
        else:
            ssh_appliance(appliance, cleanup_cmd, timeout=30)

    print(json.dumps({
        "target": target, "ok": rc == 0, "snapshot_dir": snapshot_dir,
        "overview": overview, "categories": categories, "diag_files": diag_files,
        "output_tail": text[-1500:],
    }))


# ---------------------------------------------------------------------
# Clean Up tab (David, 2026-09-21) -- frees disk space on the EM or a
# managed appliance ahead of an upgrade, from David's own clean-up
# command list (vault note "Clean Up"). Three verbs:
#   cleanupscan    read-only: what each item would remove and how big
#   cleanuppreview read-only: the exact commands a run would execute,
#                  plus a digest of them
#   cleanuprun     executes -- only when handed the digest of a preview
#                  whose commands match what it is about to run, so
#                  what the user was shown is what runs (David: "show
#                  which commands will be run, and get a go ahead").
# The browser only ever sends item ids (and, for the pick-your-own
# folders, file paths that are re-validated here) -- every command
# string comes from CLEANUP_ITEMS below, never from the request.
# Appliances are reached over ssh_appliance like every other verb, not
# `fstool oneach` (David's call).
#
# Deliberate differences from the hand-run commands in the note:
#  - globs are quoted and file items carry -type f;
#  - anything under /tmp/hat-* (this app's own uploaded/unpacked
#    bundles) and log/shared/case (this app's own case bundles -- on
#    this platform /shared/shared IS /usr/local/forescout/log/shared,
#    confirmed live) is left alone;
#  - the whole-filesystem finds skip /proc, /sys, /dev, /run and
#    /var/lib/docker;
#  - logArchive and logs/prev are emptied (-mindepth 1), the folder
#    itself stays;
#  - /tmp/snapshot* and /tmp/tomcat* keep find's own -delete on
#    purpose: it cannot remove a non-empty directory, which is what
#    protects the running tomcat's live work directory ("Directory not
#    empty" is expected there);
#  - a run is refused while an `fstool tech-support` is building on the
#    box (its snapshot lives in /tmp/snapshot*);
#  - fstool data_reset / db rescue / truncate eval_status are NOT here
#    at all -- reference text in the UI only.
# ---------------------------------------------------------------------
CLEANUP_MARK = "##CLEANUP##"
CLEANUP_ROOT_EXCLUDES = ("! -path '/proc/*' ! -path '/sys/*' ! -path '/dev/*' ! -path '/run/*' "
                         "! -path '/var/lib/docker/*'")
CLEANUP_SHARED_LOG = "/usr/local/forescout/log/shared/"
CLEANUP_BIG_FILE = "+500M"
CLEANUP_MAX_LISTED = 200        # files listed per item (biggest first); count/total always cover everything
CLEANUP_MAX_SELECTED = 500
CLEANUP_IDS_RE = r"[a-z_]{2,30}(?:,[a-z_]{2,30})*"
CLEANUP_DIGEST_RE = r"[0-9a-f]{64}"


def _cu_find(where, match, extra=""):
    """A clean-up item whose scan and delete are the same `find`, differing only in the action."""
    base = f"find {where} {match}{(' ' + extra) if extra else ''}"
    return {"scan": base + " -printf '%s\\t%p\\n'", "delete": base + " -delete"}


def _cu_root(ext):
    item = _cu_find("/", f"-type f -name '*.{ext}'", CLEANUP_ROOT_EXCLUDES)
    item["root_ext"] = "." + ext     # scanned in the one shared whole-filesystem pass, not its own
    return item


CLEANUP_ITEMS = [
    dict(id="tmp_snapshot", group="first", label="/tmp snapshot files (snapshot*)",
         note="\"Directory not empty\" errors are expected and harmless.",
         **_cu_find("/tmp/", "-name 'snapshot*'", "! -path '/tmp/hat-*'")),
    dict(id="tmp_tomcat", group="first", label="/tmp temporary tomcat files (tomcat*)",
         note="\"Directory not empty\" errors are expected and harmless -- the running tomcat's own folder stays.",
         **_cu_find("/tmp/", "-name 'tomcat*'", "! -path '/tmp/hat-*'")),
    dict(id="tmp_archives", group="first", label="/tmp zipped archives (*.tar.gz, *.tgz) -- typically installers",
         note="This app's own uploaded bundles (/tmp/hat-*) are left alone.",
         **_cu_find("/tmp/", "-type f \\( -name '*.tar.gz' -o -name '*.tgz' \\)", "! -path '/tmp/hat-*'")),
    dict(id="fsb", group="first", label="Full System Backup files (*.fsb)",
         note="Normally only on the EM; the kept copies live on the jump servers.", **_cu_root("fsb")),
    dict(id="rollback", group="first", label="Rollback files (/usr/src/rollback/)", note="",
         scan="du -sb /usr/src/rollback/* 2>/dev/null", delete="rm -fr /usr/src/rollback/*"),
    dict(id="shared_archives", group="first", label="Installer archives in log/shared (*.tar.gz, *.tgz)",
         note="This app's own case bundles (log/shared/case) are left alone -- delete those from the Tech Support tab.",
         **_cu_find(CLEANUP_SHARED_LOG, "-type f \\( -name '*.tar.gz' -o -name '*.tgz' \\)",
                    f"! -path '{CLEANUP_SHARED_LOG}case/*'")),
    dict(id="tomcat_txt", group="first", label="Tomcat log text files (log/tomcat/*.txt)", note="",
         **_cu_find("/usr/local/forescout/log/tomcat/", "-type f -name '*.txt'")),
    dict(id="tomcat_archive", group="first", label="Tomcat log archives (log/tomcat/log/logArchive)", note="",
         **_cu_find("/usr/local/forescout/log/tomcat/log/logArchive/", "-mindepth 1")),
    dict(id="apache_prev", group="first", label="Apache previous logs (/usr/local/apache2/logs/prev)", note="",
         **_cu_find("/usr/local/apache2/logs/prev/", "-mindepth 1")),

    dict(id="fpi", group="second", label="Module/plugin installer files (*.fpi)",
         note="Keep any that the upgrade itself needs.", **_cu_root("fpi")),
    dict(id="fsp", group="second", label="Upgrade installer files (*.fsp)",
         note="Keep the one you are about to upgrade with.", **_cu_root("fsp")),
    dict(id="fslog_txt", group="second", label="/fslog/*.txt", note="Some may be useful -- review first.",
         **_cu_find("/fslog/", "-maxdepth 1 -type f -name '*.txt'")),
    dict(id="fslog_log", group="second", label="/fslog/*.log", note="Some may be useful -- review first.",
         **_cu_find("/fslog/", "-maxdepth 1 -type f -name '*.log'")),
    dict(id="fslog_engine", group="second", label="/fslog/engine.log.*", note="",
         **_cu_find("/fslog/", "-maxdepth 1 -type f -name 'engine.log.*'")),
    dict(id="fslog_webreports", group="second", label="/fslog/webreports_nodeid.*", note="",
         **_cu_find("/fslog/", "-maxdepth 1 -type f -name 'webreports_nodeid.*'")),
    dict(id="fslog_watchdog", group="second", label="/fslog/watch_dog.log.*", note="",
         **_cu_find("/fslog/", "-maxdepth 1 -type f -name 'watch_dog.log.*'")),
    dict(id="shared_txt", group="second", label="Shared system log text files (log/shared/*.txt)",
         note="Some may be useful -- review first.",
         **_cu_find(CLEANUP_SHARED_LOG, "-type f -name '*.txt'", f"! -path '{CLEANUP_SHARED_LOG}case/*'")),
    dict(id="source_log", group="second", label="Database table source_log (host / policy logging)",
         note="Empties the whole table. The service keeps running.",
         scan="fstool db diskspace 2>/dev/null | grep public.source_log",
         delete="psql -c 'truncate source_log'", table=True),

    dict(id="sel_shared", group="select", label="/shared/ -- pick files", select_dir="/shared",
         note="Engineers keep scripts and upgrade files here -- only tick what you are certain about."),
    dict(id="sel_sharedshared", group="select", label="/shared/shared/ -- pick files", select_dir="/shared/shared",
         note="Same as /shared/ -- tech-support .tgz bundles here are normally safe to delete."),
    dict(id="sel_tmp", group="select", label="/tmp/ -- pick files", select_dir="/tmp",
         note="Last resort -- take guidance from Forescout support before removing anything here."),
]
CLEANUP_BY_ID = {i["id"]: i for i in CLEANUP_ITEMS}


def _cu_exec(mode, appliance, script, timeout, input=None):
    return (run(["bash", "-c", script], timeout=timeout, input=input) if mode == "em"
            else ssh_appliance(appliance, script, timeout=timeout, input=input))


def _cu_sections(text):
    """{name: body} for a script whose parts are each introduced by an `echo ##CLEANUP##<name>##` line."""
    parts = re.split(rf"^{re.escape(CLEANUP_MARK)}([A-Za-z0-9_:\-]+)##\n?", text, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def _cu_size_lines(body):
    rows = []
    for line in body.splitlines():
        size, sep, path = line.partition("\t")
        if sep and size.isdigit() and path:
            rows.append((int(size), path))
    return rows


def _cu_summary(rows):
    rows = sorted(rows, reverse=True)
    return {
        "count": len(rows), "bytes": sum(s for s, _ in rows),
        "files": [{"path": p, "bytes": s} for s, p in rows[:CLEANUP_MAX_LISTED]],
    }


CLEANUP_DF = "df -hP -x tmpfs -x devtmpfs -x efivarfs -x overlay 2>/dev/null"
# "fstool ... tech-support", not bare "tech-support": this app's own container is named
# forescout-tech-support-collector, and a `docker exec` into it matched the bare word (seen live).
CLEANUP_BUSY = "pgrep -af '[f]stool.*tech-support' 2>/dev/null"


def do_cleanup_scan(target):
    """Read-only. One round trip to the box: free space, whether a tech-support build is running,
    what every clean-up item would remove (count, total, biggest files), the pick-your-own folders'
    files, source_log's size, files over 500MB and the ten biggest folders under /usr."""
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")

    lines = [f"echo '{CLEANUP_MARK}df##'; {CLEANUP_DF}", f"echo '{CLEANUP_MARK}busy##'; {CLEANUP_BUSY}"]
    root_names = []
    for item in CLEANUP_ITEMS:
        if item.get("root_ext"):
            root_names.append(f"-name '*{item['root_ext']}'")
        elif item.get("select_dir"):
            lines.append(f"echo '{CLEANUP_MARK}item:{item['id']}##'; "
                         f"find {item['select_dir']}/ -maxdepth 1 -type f -printf '%s\\t%p\\n' 2>/dev/null")
        else:
            lines.append(f"echo '{CLEANUP_MARK}item:{item['id']}##'; {item['scan']} 2>/dev/null")
    lines.append(f"echo '{CLEANUP_MARK}root##'; find / -type f \\( {' -o '.join(root_names)} -o "
                 f"-size {CLEANUP_BIG_FILE} \\) {CLEANUP_ROOT_EXCLUDES} -printf '%D:%i\\t%s\\t%p\\n' 2>/dev/null")
    lines.append(f"echo '{CLEANUP_MARK}du##'; du -xh /usr/* 2>/dev/null | sort -hr | head -10")
    out, err, rc = _cu_exec(mode, appliance, "\n".join(lines), timeout=900)
    sections = _cu_sections(out)
    if "df" not in sections:
        fail(f"Scan of {target} returned nothing usable ({(err or '').strip()[:300] or 'rc=' + str(rc)})")

    # The same file shows up once per bind mount (confirmed live: one .fsb under /fslog, /shared/log
    # AND /usr/local/forescout/log) -- counted once, by device:inode, or the totals come out tripled.
    seen, root_body = set(), []
    for line in sections.get("root", "").splitlines():
        inode, sep, rest = line.partition("\t")
        if sep and inode not in seen:
            seen.add(inode)
            root_body.append(rest)
    root_rows = _cu_size_lines("\n".join(root_body))
    items = []
    for item in CLEANUP_ITEMS:
        entry = {"id": item["id"], "group": item["group"], "label": item["label"], "note": item.get("note", ""),
                 "selectable": bool(item.get("select_dir")), "table": bool(item.get("table"))}
        if item.get("table"):
            m = re.search(r"\|\s*(.+?)\s*$", sections.get(f"item:{item['id']}", "").strip())
            entry.update(count=1 if m else 0, bytes=None, size_text=m.group(1) if m else None, files=[])
        elif item.get("root_ext"):
            entry.update(_cu_summary([r for r in root_rows if r[1].endswith(item["root_ext"])]))
        else:
            entry.update(_cu_summary(_cu_size_lines(sections.get(f"item:{item['id']}", ""))))
        items.append(entry)

    big = sorted((r for r in root_rows if r[0] >= 500 * 1024 * 1024), reverse=True)[:50]
    print(json.dumps({
        "target": target, "is_em": mode == "em", "df": sections["df"].rstrip(),
        "busy": [l for l in sections.get("busy", "").splitlines() if l.strip()],
        "items": items, "big_files": [{"path": p, "bytes": s} for s, p in big],
        "top_usr_dirs": sections.get("du", "").rstrip(),
    }))


def _cu_read_selection():
    """{item_id: [path, ...]} from stdin JSON -- the pick-your-own files. Every path is re-checked here:
    a plain name directly inside that item's own folder, no control characters, nothing nested."""
    raw = sys.stdin.read(1_000_000) if not sys.stdin.isatty() else ""
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        fail("Selected-files list is not valid JSON.")
    selection = {}
    for item_id, paths in (data.get("files") or {}).items():
        item = CLEANUP_BY_ID.get(item_id)
        if not item or not item.get("select_dir") or not isinstance(paths, list):
            fail(f"'{item_id}' does not take a file selection.")
        if len(paths) > CLEANUP_MAX_SELECTED:
            fail(f"Too many files selected for {item['label']} (max {CLEANUP_MAX_SELECTED} per run).")
        prefix = item["select_dir"] + "/"
        for p in paths:
            name = p[len(prefix):] if isinstance(p, str) and p.startswith(prefix) else ""
            if (not name or "/" in name or name in (".", "..") or len(p) > 400
                    or any(ord(c) < 32 or ord(c) == 127 for c in p)):
                fail(f"'{p}' is not a file directly inside {prefix}")
        selection[item_id] = sorted(set(paths))
    return selection


def _cu_steps(ids_csv, selection):
    """The ordered commands a run executes, built only from CLEANUP_ITEMS (+ the validated selection).
    cleanuppreview and cleanuprun both call this, so the two can only differ if the request differs --
    and the digest catches that."""
    steps = []
    for item_id in ids_csv.split(","):
        item = CLEANUP_BY_ID.get(item_id)
        if item is None:
            fail(f"'{item_id}' is not a clean-up item.")
        if item.get("select_dir"):
            for p in selection.get(item_id, []):
                q = shlex.quote(p)
                steps.append({"id": item_id, "label": item["label"], "note": "",
                              "command": f"[ -f {q} -a ! -L {q} ] && rm -f -- {q}"})
        else:
            steps.append({"id": item_id, "label": item["label"], "note": item.get("note", ""),
                          "command": item["delete"]})
    if not steps:
        fail("Nothing selected to clean up.")
    return steps


def _cu_digest(target, steps):
    return hashlib.sha256("\n".join([target] + [s["command"] for s in steps]).encode()).hexdigest()


CLEANUP_AUDIT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cleanup-audit.log")


def _cu_audit(line):
    """Every clean-up run, with each command and its exit code, kept next to this script on the EM."""
    try:
        with open(CLEANUP_AUDIT_PATH, "a") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()) + " " + line + "\n")
    except OSError:
        pass


def do_cleanup_preview(target, ids_csv):
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    steps = _cu_steps(ids_csv, _cu_read_selection())
    print(json.dumps({"target": target, "is_em": mode == "em", "steps": steps,
                      "digest": _cu_digest(target, steps)}))


def do_cleanup_run(target, ids_csv, digest):
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    steps = _cu_steps(ids_csv, _cu_read_selection())
    if _cu_digest(target, steps) != digest:
        fail("Refused: these are not the commands that were previewed. Preview again, then run.")

    bout, berr, brc = _cu_exec(mode, appliance, CLEANUP_BUSY, timeout=30)
    if bout.strip():
        fail(f"Refused: an fstool tech-support build is running on {target} (its snapshot lives in /tmp). "
             "Run the clean up once it has finished.")

    lines = [f"echo '{CLEANUP_MARK}before##'; {CLEANUP_DF}"]
    for n, s in enumerate(steps):
        lines.append(f"echo '{CLEANUP_MARK}step:{n}##'; ( {s['command']} ) 2>&1; r=$?; echo; "
                     f"echo \"{CLEANUP_MARK}rc:{n}##$r\"")
    lines.append(f"sync; echo '{CLEANUP_MARK}after##'; {CLEANUP_DF}")
    t0 = time.time()
    out, err, rc = _cu_exec(mode, appliance, "\n".join(lines), timeout=1800)
    sections = _cu_sections(out)
    results = []
    for n, s in enumerate(steps):
        ran = f"step:{n}" in sections
        step_rc = (sections.get(f"rc:{n}", "").strip() or None) if ran else None
        results.append({**s, "ran": ran, "rc": int(step_rc) if step_rc and step_rc.lstrip("-").isdigit() else None,
                        "output": sections.get(f"step:{n}", "").strip()[-4000:]})
    _cu_audit(f"cleanup on {target}: {len(steps)} command(s), {int(time.time() - t0)}s -- "
                  + "; ".join(f"{r['command']} => rc={r['rc']}" for r in results))
    print(json.dumps({
        "target": target, "ok": all(r["ran"] for r in results), "steps": results,
        "df_before": sections.get("before", "").rstrip(), "df_after": sections.get("after", "").rstrip(),
        # NOT named "error": forescout_client._run_verb treats any reply carrying an "error" key as a
        # failed call -- a null one turned two real, successful runs into a red "None" box (2026-09-21).
        "incomplete": None if "after" in sections else ((err or "").strip()[:300] or "the run did not finish"),
    }))



# ---------------------------------------------------------------------------
# Admission Rate tab (David, 2026-09-23): eyeSight's Admission TAP control --
# the engine-side throttle that stops re-checking a host's properties once it
# has seen too many admission events (see the vault's "Admission TAP" write-
# up). Properties and defaults are exactly what forescout.jar's
# forescout.common.networkpolicy.engine.FSAdmTap reads at class init
# (verified from the bytecode 2026-09-23 on the lab EM):
#   fs.adm.tap.enabled                 true         master switch
#   fs.adm.activity.thresh.counts      100,1000     appliance-wide admissions ...
#   fs.adm.activity.thresh.sec.periods 3600,36000   ... over these windows -> adm.tap.active
#   fs.adm.tap.count                   5            per host: this many of one type ...
#   fs.adm.tap.period.sec              36000        ... in this window -> that type ignored for the host
#   fs.adm.tap.purge.period.sec        3600         per-host history purge period
# They are static finals: `fstool set_property` stores a value (the supported
# path -- local.properties, pushed to the live engine when it is up) but the
# engine only reads it at start, so a change needs `fstool service restart` on
# that box. Status comes from stats/today.log: adm.tap.active once a minute and
# adm.tap.accept.<type> / adm.tap.discard.<type> counters -- discard is exactly
# "admissions this appliance ignored". Which HOSTS are currently throttled lives
# only in engine memory (no CLI exposes it), so that is not claimed here.
#
#   admtapstatus  <target>            read-only: settings + today.log stats
#   admtappreview <target>            values on stdin -> exact commands + digest
#   admtapapply   <target> <digest>   values on stdin, refused unless they hash to the preview
#   admtaprestart <target> <digest>   fstool service restart, refused unless the digest matches
# ---------------------------------------------------------------------------
ADMTAP_PROPS = [
    {"key": "fs.adm.tap.enabled", "default": "true", "kind": "bool", "label": "Admission TAP control enabled",
     "help": "Master switch for the whole mechanism. Off = every admission event triggers the normal property recheck, however often it happens."},
    {"key": "fs.adm.activity.thresh.counts", "default": "100,1000", "kind": "intlist", "label": "Appliance-wide admission thresholds (counts)",
     "help": "The appliance enters the TAP control state when it has seen at least this many admission events, across ALL endpoints, within the matching window below. Two values, checked independently (default 100 and 1,000)."},
    {"key": "fs.adm.activity.thresh.sec.periods", "default": "3600,36000", "kind": "intlist", "label": "Appliance-wide windows (seconds)",
     "help": "The windows for the counts above, in seconds (default 3600 = 1 h and 36000 = 10 h). Same number of values as the counts."},
    {"key": "fs.adm.tap.count", "default": "5", "kind": "int", "label": "Per-host repeated admissions",
     "help": "While TAP control is active: once ONE host has this many admission events of the SAME type (offline->online, new IP, wireless, ...) inside the per-host window, further events of that type are ignored for it -- its actively-resolved properties (SNMP, WMI, ...) stop being rechecked. Default 5."},
    {"key": "fs.adm.tap.period.sec", "default": "36000", "kind": "int", "label": "Per-host window (seconds)",
     "help": "The window for the per-host count, in seconds (default 36000 = 10 h)."},
    {"key": "fs.adm.tap.purge.period.sec", "default": "3600", "kind": "int", "label": "Per-host history purge period (seconds)",
     "help": "How often the engine drops expired per-host admission history (default 3600 = 1 h). Rarely worth changing."},
]
ADMTAP_BY_KEY = {p["key"]: p for p in ADMTAP_PROPS}
ADMTAP_KEY_RE = r"fs\.adm\.(?:tap\.(?:enabled|count|period\.sec|purge\.period\.sec)|activity\.thresh\.(?:counts|sec\.periods))"
ADMTAP_VALUE_RE = re.compile(r"^(?:true|false|\d{1,9}(?:,\d{1,9}){0,7})$")
ADMTAP_DIGEST_RE = r"[0-9a-f]{64}"
ADMTAP_MARK = "##ADMTAP##"
ADMTAP_STATS = "/usr/local/forescout/stats/today.log"
ADMTAP_AUDIT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "admission-rate-audit.log")


def _admtap_audit(line):
    try:
        with open(ADMTAP_AUDIT_PATH, "a") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()) + " " + line + "\n")
    except OSError:
        pass


def _admtap_resolve(target):
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    return mode, appliance


def do_admtap_status(target):
    """Read-only: the six properties (fstool get_property; blank = default) and the day's
    adm.tap.* stats from the box's own today.log."""
    mode, appliance = _admtap_resolve(target)
    keys = " ".join(p["key"] for p in ADMTAP_PROPS)
    script = (f"echo '{ADMTAP_MARK}props##'; fstool get_property {keys} 2>/dev/null; "
              f"echo '{ADMTAP_MARK}stats##'; grep -E ' adm\\.tap\\.' {ADMTAP_STATS} 2>/dev/null; "
              f"echo '{ADMTAP_MARK}uptime##'; fstool service status 2>/dev/null | head -3; "
              f"echo '{ADMTAP_MARK}now##'; date +%s")
    out, err, rc = _cu_exec(mode, appliance, script, timeout=120)
    sections = _cu_sections(out.replace(ADMTAP_MARK, CLEANUP_MARK))
    if "props" not in sections:
        fail(f"{target} returned nothing usable ({(err or '').strip()[:300] or 'rc=' + str(rc)})")
    current = {}
    for line in sections["props"].splitlines():
        k, sep, v = line.partition("=")
        if sep and k.strip() in ADMTAP_BY_KEY:
            current[k.strip()] = v.strip()
    settings = []
    for p in ADMTAP_PROPS:
        v = current.get(p["key"], "")
        settings.append({**p, "value": v or p["default"], "overridden": bool(v), "raw": v})
    # today.log lines: "p <epoch> cu <pid> adm.tap.<key> <value>" (a one-letter record marker first --
    # confirmed on the lab EM 2026-09-23; `tss print` hides it, the raw file has it)
    active_minutes, active_true, hourly = 0, 0, {}
    accept, discard, purge = {}, {}, {}
    last_active, last_ts = None, None
    for line in sections.get("stats", "").splitlines():
        parts = line.split()
        idx = next((i for i, tok in enumerate(parts) if tok.startswith("adm.tap.")), None)
        if idx is None or idx < 1 or idx + 1 >= len(parts):
            continue
        epoch = next((tok for tok in parts[:idx] if tok.isdigit() and len(tok) >= 9), None)
        if epoch is None:
            continue
        ts, key, val = int(epoch), parts[idx], parts[idx + 1]
        hour = ts - ts % 3600
        h = hourly.setdefault(hour, {"active": 0, "minutes": 0, "accept": 0, "discard": 0})
        if key == "adm.tap.active":
            active_minutes += 1
            h["minutes"] += 1
            if val == "true":
                active_true += 1
                h["active"] += 1
            last_active, last_ts = (val == "true"), ts
        elif key.startswith("adm.tap.accept.") and val.isdigit():
            accept[key[15:]] = accept.get(key[15:], 0) + int(val)
            h["accept"] += int(val)
        elif key.startswith("adm.tap.discard.") and val.isdigit():
            discard[key[16:]] = discard.get(key[16:], 0) + int(val)
            h["discard"] += int(val)
        elif key.startswith("adm.tap.purge.") and val.isdigit():
            purge[key[14:]] = purge.get(key[14:], 0) + int(val)
    print(json.dumps({
        "target": target, "is_em": mode == "em", "settings": settings,
        "now": int((sections.get("now", "").strip() or "0") or 0),
        "service": sections.get("uptime", "").strip()[:300],
        "tap": {"active_now": last_active, "active_at": last_ts, "minutes_sampled": active_minutes, "minutes_active": active_true,
                "accept": accept, "discard": discard, "purge": purge,
                "hourly": [{"hour": h, **v} for h, v in sorted(hourly.items())]},
    }))


def _admtap_read_values():
    """{key: value} from stdin JSON; every key must be one of the six, every value the right shape."""
    raw = sys.stdin.read(100_000) if not sys.stdin.isatty() else ""
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        fail("Settings are not valid JSON.")
    values = {}
    for k, v in (data.get("values") or {}).items():
        p = ADMTAP_BY_KEY.get(k)
        if p is None:
            fail(f"'{k}' is not an Admission TAP setting.")
        v = str(v).strip().replace(" ", "")
        if v == "" or v == "default":
            values[k] = None  # = remove the override
            continue
        if not ADMTAP_VALUE_RE.match(v):
            fail(f"'{k}': '{v}' is not a valid value.")
        if p["kind"] == "bool" and v not in ("true", "false"):
            fail(f"'{k}' must be true or false.")
        if p["kind"] == "int" and not (v.isdigit() and 1 <= int(v) <= 999_999_999):
            fail(f"'{k}' must be a whole number of at least 1.")
        if p["kind"] == "intlist" and not all(x.isdigit() and int(x) >= 1 for x in v.split(",")):
            fail(f"'{k}' must be whole numbers of at least 1, comma-separated.")
        values[k] = v
    counts = values.get("fs.adm.activity.thresh.counts")
    periods = values.get("fs.adm.activity.thresh.sec.periods")
    if counts and periods and len(counts.split(",")) != len(periods.split(",")):
        fail("The appliance-wide counts and windows must have the same number of values.")
    return values


def _admtap_steps(values):
    steps = []
    for k, v in values.items():
        if v is None:
            steps.append({"key": k, "value": None, "command": f"fstool remove_property {k}"})
        else:
            steps.append({"key": k, "value": v, "command": f"fstool set_property {k} {v}"})
    return steps


def _admtap_digest(target, steps):
    return hashlib.sha256("\n".join([target] + [s["command"] for s in steps]).encode()).hexdigest()


def do_admtap_preview(target):
    mode, appliance = _admtap_resolve(target)
    steps = _admtap_steps(_admtap_read_values())
    if not steps:
        fail("Nothing to change.")
    print(json.dumps({"target": target, "is_em": mode == "em", "steps": steps, "digest": _admtap_digest(target, steps),
                      "restart_command": "fstool service restart",
                      "note": "The engine reads these once at start: nothing changes until the CounterACT service on "
                              f"{target} is restarted."}))


def do_admtap_apply(target, digest):
    mode, appliance = _admtap_resolve(target)
    steps = _admtap_steps(_admtap_read_values())
    if not steps or _admtap_digest(target, steps) != digest:
        fail("Refused: these are not the settings that were previewed. Preview again, then apply.")
    lines = []
    for n, st in enumerate(steps):
        lines.append(f"echo '{ADMTAP_MARK}step:{n}##'; ( {st['command']} ) 2>&1; r=$?; echo; echo \"{ADMTAP_MARK}rc:{n}##$r\"")
    keys = " ".join(p["key"] for p in ADMTAP_PROPS)
    lines.append(f"echo '{ADMTAP_MARK}props##'; fstool get_property {keys} 2>/dev/null")
    t0 = time.time()
    out, err, rc = _cu_exec(mode, appliance, "\n".join(lines), timeout=300)
    sections = _cu_sections(out.replace(ADMTAP_MARK, CLEANUP_MARK))
    results = []
    for n, st in enumerate(steps):
        ran = f"step:{n}" in sections
        step_rc = (sections.get(f"rc:{n}", "").strip() or None) if ran else None
        results.append({**st, "ran": ran, "rc": int(step_rc) if step_rc and step_rc.lstrip("-").isdigit() else None,
                        "output": sections.get(f"step:{n}", "").strip()[-1000:]})
    after = {}
    for line in sections.get("props", "").splitlines():
        k, sep, v = line.partition("=")
        if sep and k.strip() in ADMTAP_BY_KEY:
            after[k.strip()] = v.strip()
    _admtap_audit(f"apply on {target}: " + "; ".join(f"{r['command']} => rc={r['rc']}" for r in results) + f" ({int(time.time() - t0)}s)")
    print(json.dumps({"target": target, "ok": all(r["ran"] and r["rc"] == 0 for r in results), "steps": results,
                      "after": [{"key": p["key"], "value": after.get(p["key"]) or p["default"], "overridden": bool(after.get(p["key"]))} for p in ADMTAP_PROPS],
                      "incomplete": None if "props" in sections else ((err or "").strip()[:300] or "the run did not finish"),
                      "restart_required": True}))


def do_admtap_restart(target, digest):
    """`fstool service restart` on the target -- the disruptive half. Refused unless the caller hands over
    the digest of the settings preview it belongs to (so a restart can never be requested on its own by a
    stray call), and never bundled with apply."""
    mode, appliance = _admtap_resolve(target)
    if not re.fullmatch(ADMTAP_DIGEST_RE, digest or ""):
        fail("Refused: no matching settings preview.")
    _admtap_audit(f"service restart requested on {target} (settings digest {digest[:12]})")
    t0 = time.time()
    # A restart drops this very SSH session's sibling processes on an appliance; run it detached and
    # report back once the service says it is up again (polled from here).
    script = ("nohup sh -c 'fstool service restart' > /tmp/admtap-restart.log 2>&1 < /dev/null & "
              "echo started")
    out, err, rc = _cu_exec(mode, appliance, script, timeout=60)
    if "started" not in out:
        fail(f"Could not start the restart on {target}: {(err or out or '').strip()[:300]}")
    status = ""
    deadline = time.time() + 900
    while time.time() < deadline:
        time.sleep(15)
        o, e, r = _cu_exec(mode, appliance, "fstool service status 2>/dev/null | head -1", timeout=30)
        status = (o or "").strip()
        if "running" in status.lower():
            break
    _admtap_audit(f"service restart on {target}: '{status}' after {int(time.time() - t0)}s")
    print(json.dumps({"target": target, "ok": "running" in status.lower(), "status": status,
                      "seconds": int(time.time() - t0),
                      "incomplete": None if "running" in status.lower() else "the service did not report running within 15 minutes"}))


# ---------------------------------------------------------------------------
# Scripts tab (David, 2026-12-11): signed script packages, loaded through the
# app and run on the EM or an appliance. "Make sure only signed zips are run."
#
# A package is a plain .zip (see pack-sign.py for the format and the signing
# tool): the script files, an optional manifest.json, MANIFEST.sha256 (one
# sha256 per file) and MANIFEST.sha256.sig (RSA-SHA256 over that list). It is
# accepted only when the signature verifies against one of the public keys in
# PACK_SIGNERS_DIR, every listed file matches its hash, and no unlisted file
# exists. The same check runs at upload AND again before every run, on the
# unpacked tree, so nothing changed on disk can run either. The trust list is
# a root-only directory on this EM, installed by Deploy.sh; the app has no
# verb that can add to it.
#
# Layout under packs/ (next to this script):
#   <name>/                the signed files, exactly as in the zip
#   .zips/<name>.zip       the uploaded zip, kept for reference
#   .meta/<name>.json      the pack record (manifest + who/when/signer)
#   .runs/<name>/<id>/     one run: runner.sh, pid, rc, output.log, status.json
# An appliance run copies the pack to PACK_APPLIANCE_DIR/<name> on that box
# over the EM's own root trust and keeps the run files there; this EM keeps
# the status record and reads output/rc/pid back over SSH.
#
#   packupload <zip> <user>            zip bytes on stdin -> verify, unpack, record
#   packlist | packinfo <name> | packdelete <name>
#   packpreview <name> <target>        {"values":{},"extra":""} on stdin -> command + digest
#   packrun <name> <target> <digest> <user>   same stdin; refused unless the digest matches
#   packstatus <name> <run> | packkill <name> <run> | packruns
#   packoutput <name> <run>            full output text (JSON)
#   packcollect <name> <run>           zip of the manifest's outputs (BEGIN-BINARY)
# ---------------------------------------------------------------------------
PACKS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "packs")
PACK_SIGNERS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pack-signers")
PACK_AUDIT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts-audit.log")
PACK_APPLIANCE_DIR = "/root/scripts/webapp-packs"
PACK_SUMS, PACK_SIG, PACK_MANIFEST = "MANIFEST.sha256", "MANIFEST.sha256.sig", "manifest.json"
PACK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
PACK_ZIP_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,120}\.zip$")
PACK_RUN_ID_RE = re.compile(r"^\d{13}-[0-9a-f]{6}$")
PACK_USER_RE = re.compile(r"^[A-Za-z0-9_.@\-]{1,64}$")
PACK_ARG_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
PACK_FLAG_RE = re.compile(r"^-{1,2}[A-Za-z0-9][A-Za-z0-9_-]{0,40}$")
PACK_OUTPUT_GLOB_RE = re.compile(r"^[A-Za-z0-9_./*?@+-]{1,300}$")
PACK_INTERPRETERS = ("bash", "sh", "python3")
PACK_RUNS_ON = ("em", "appliance", "any")
PACK_MAX_ZIP_BYTES = 50 * 1024 * 1024
PACK_MAX_FILES = 500
PACK_MAX_UNPACKED_BYTES = 200 * 1024 * 1024
PACK_MAX_FILE_BYTES = 100 * 1024 * 1024
PACK_MAX_ARGS = 32
PACK_ARG_MAX_LEN = 300
PACK_OUTPUT_TAIL_BYTES = 400_000
PACK_OUTPUT_FULL_BYTES = 5_000_000
PACK_ENTRY_TEXT_BYTES = 200_000
PACK_RUNS_LISTED = 40


def _pack_audit(line):
    try:
        with open(PACK_AUDIT_PATH, "a") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()) + " " + line + "\n")
    except OSError:
        pass


def _pack_validate_manifest(raw, files):
    """Same rules as pack-sign.py's validate_manifest -- keep the two in step. Raises ValueError."""
    if raw is None:
        scripts = [f for f in files if "/" not in f and f.lower().endswith((".sh", ".py"))]
        if len(scripts) != 1:
            raise ValueError("no manifest.json and the zip root does not hold exactly one .sh/.py entry script "
                             f"(found {len(scripts)}) -- add a manifest.json naming the entry")
        raw = {"entry": scripts[0]}
    if not isinstance(raw, dict):
        raise ValueError("manifest.json must hold a JSON object")
    m = {}
    name = raw.get("name")
    if name is not None and not (isinstance(name, str) and PACK_NAME_RE.match(name)):
        raise ValueError("manifest name must be 1-40 chars: lower-case letters, digits, '_' or '-'")
    m["name"] = name
    for key in ("version", "description"):
        v = raw.get(key, "")
        if not isinstance(v, str) or len(v) > 400:
            raise ValueError(f"manifest {key} must be a string of at most 400 characters")
        m[key] = v
    entry = raw.get("entry")
    if not isinstance(entry, str) or not entry or entry.startswith("/") or ".." in entry.split("/") or "\\" in entry:
        raise ValueError("manifest entry must be a relative path inside the package")
    if entry not in files:
        raise ValueError(f"manifest entry '{entry}' is not in the package")
    m["entry"] = entry
    interp = raw.get("interpreter")
    if interp is None:
        interp = "python3" if entry.lower().endswith(".py") else "bash"
    if interp not in PACK_INTERPRETERS:
        raise ValueError(f"manifest interpreter must be one of {', '.join(PACK_INTERPRETERS)}")
    m["interpreter"] = interp
    runs_on = raw.get("runs_on", "em")
    if runs_on not in PACK_RUNS_ON:
        raise ValueError(f"manifest runs_on must be one of {', '.join(PACK_RUNS_ON)}")
    m["runs_on"] = runs_on
    args = raw.get("args", [])
    if not isinstance(args, list) or len(args) > 20:
        raise ValueError("manifest args must be a list of at most 20 entries")
    norm_args, seen = [], set()
    for a in args:
        if not isinstance(a, dict) or not isinstance(a.get("name"), str) or not PACK_ARG_NAME_RE.match(a["name"]):
            raise ValueError("every manifest arg needs a name of 1-40 letters/digits/'_'/'-'")
        if a["name"] in seen:
            raise ValueError(f"manifest arg '{a['name']}' is listed twice")
        seen.add(a["name"])
        flag = a.get("flag")
        if flag is not None and not (isinstance(flag, str) and PACK_FLAG_RE.match(flag)):
            raise ValueError(f"manifest arg '{a['name']}': flag must look like -x or --long-name")
        for key in ("label", "default", "help"):
            v = a.get(key, "")
            if not isinstance(v, str) or len(v) > 300 or "\n" in v:
                raise ValueError(f"manifest arg '{a['name']}': {key} must be a single-line string of at most 300 characters")
        norm_args.append({"name": a["name"], "label": a.get("label") or a["name"], "default": a.get("default", ""),
                          "required": bool(a.get("required", False)), "flag": flag, "help": a.get("help", "")})
    m["args"] = norm_args
    m["allow_extra_args"] = bool(raw.get("allow_extra_args", True))
    t = raw.get("timeout_seconds", 1800)
    if not isinstance(t, int) or isinstance(t, bool) or not 60 <= t <= 14400:
        raise ValueError("manifest timeout_seconds must be a whole number from 60 to 14400")
    m["timeout_seconds"] = t
    outputs = raw.get("outputs", [])
    if not isinstance(outputs, list) or len(outputs) > 20 or not all(
            isinstance(o, str) and PACK_OUTPUT_GLOB_RE.match(o) and ".." not in o.split("/") for o in outputs):
        raise ValueError("manifest outputs must be a list of at most 20 path/glob strings "
                         "(letters, digits, _ . / * ? @ + -, no '..')")
    m["outputs"] = outputs
    extra = set(raw) - {"name", "version", "description", "entry", "interpreter", "runs_on", "args",
                        "allow_extra_args", "timeout_seconds", "outputs"}
    if extra:
        raise ValueError(f"manifest.json has unknown keys: {', '.join(sorted(extra))}")
    return m


def _pack_walk(folder):
    out = []
    for root, dirs, files in os.walk(folder):
        dirs[:] = sorted(dirs)
        for f in sorted(files):
            full = os.path.join(root, f)
            if os.path.islink(full):
                raise ValueError(f"{os.path.relpath(full, folder)} is a symbolic link -- packages hold plain files only")
            out.append(os.path.relpath(full, folder).replace(os.sep, "/"))
    return sorted(out)


def _pack_sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _pack_parse_sums(text):
    entries = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64})  (\S.*)", line)
        if not m or m.group(2) in entries:
            raise ValueError(f"{PACK_SUMS} line {n} is malformed or repeats a path")
        entries[m.group(2)] = m.group(1)
    return entries


def _pack_signers():
    """The trusted public keys: every *.pem in PACK_SIGNERS_DIR (root-only; Deploy.sh installs the package's
    pack-signers/, more can be dropped in by hand). [] when the directory is missing or empty."""
    if not os.path.isdir(PACK_SIGNERS_DIR):
        return []
    return sorted(os.path.join(PACK_SIGNERS_DIR, f) for f in os.listdir(PACK_SIGNERS_DIR) if f.endswith(".pem"))


_pack_fp_cache = {}


def _pack_fingerprint(pem):
    if pem not in _pack_fp_cache:
        # not run(): that helper decodes as text and the DER bytes are needed raw
        try:
            p = subprocess.run(["openssl", "pkey", "-pubin", "-in", pem, "-outform", "DER"], capture_output=True, timeout=20)
            _pack_fp_cache[pem] = hashlib.sha256(p.stdout).hexdigest() if p.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            _pack_fp_cache[pem] = None
    return _pack_fp_cache[pem]


def _pack_verify_dir(folder):
    """
    The gate. Returns (manifest, signer_pem, files, sums_sha256) or raises ValueError with the reason:
    signature missing / not from a trusted signer / a file changed, added or missing since signing /
    manifest invalid. Called at upload and again before every preview and run.
    """
    sums_path, sig_path = os.path.join(folder, PACK_SUMS), os.path.join(folder, PACK_SIG)
    if not os.path.isfile(sums_path) or not os.path.isfile(sig_path):
        raise ValueError(f"the package is not signed ({PACK_SUMS} / {PACK_SIG} missing). Sign it with pack-sign.py.")
    signers = _pack_signers()
    if not signers:
        raise ValueError(f"no trusted signer keys are installed on the EM ({PACK_SIGNERS_DIR} is empty) -- "
                         "re-run Deploy.sh, or place the signer's public key .pem there as root")
    signer = None
    for pem in signers:
        out, err, rc = run(["openssl", "dgst", "-sha256", "-verify", pem, "-signature", sig_path, sums_path], timeout=30)
        if rc == 0 and "Verified OK" in out:
            signer = pem
            break
    if signer is None:
        names = ", ".join(os.path.basename(p) for p in signers)
        raise ValueError(f"the signature does not verify against any trusted signer (trusted: {names})")
    with open(sums_path, encoding="utf-8") as f:
        sums_text = f.read()
    listed = _pack_parse_sums(sums_text)
    present = [f for f in _pack_walk(folder) if f not in (PACK_SUMS, PACK_SIG)]
    unlisted = sorted(set(present) - set(listed))
    missing = sorted(set(listed) - set(present))
    if unlisted:
        raise ValueError(f"file(s) not covered by the signature: {', '.join(unlisted[:10])}")
    if missing:
        raise ValueError(f"signed file(s) missing from the package: {', '.join(missing[:10])}")
    for rel, digest in listed.items():
        if _pack_sha256_file(os.path.join(folder, rel)) != digest:
            raise ValueError(f"'{rel}' does not match its signed hash -- the package was changed after signing")
    raw = None
    if PACK_MANIFEST in listed:
        with open(os.path.join(folder, PACK_MANIFEST), encoding="utf-8") as f:
            try:
                raw = json.load(f)
            except ValueError as e:
                raise ValueError(f"{PACK_MANIFEST} is not valid JSON: {e}")
    manifest = _pack_validate_manifest(raw, present)
    return manifest, signer, present, hashlib.sha256(sums_text.encode()).hexdigest()


def _pack_safe_extract(zip_path, dest):
    """Unpacks a zip, refusing absolute paths, '..', symlinks, oversize or too many files; a single
    top-level folder wrapping everything is stripped."""
    with zipfile.ZipFile(zip_path) as zf:
        infos = [i for i in zf.infolist() if not i.filename.endswith("/")]
        if not infos:
            raise ValueError("the zip is empty")
        if len(infos) > PACK_MAX_FILES:
            raise ValueError(f"the zip holds more than {PACK_MAX_FILES} files")
        total = 0
        for i in infos:
            name = i.filename.replace("\\", "/")
            parts = name.split("/")
            if name.startswith("/") or ".." in parts or "" in parts[:-1] or ":" in parts[0]:
                raise ValueError(f"unsafe path in the zip: {i.filename}")
            if (i.external_attr >> 16) & 0o170000 == stat.S_IFLNK:
                raise ValueError(f"symbolic link in the zip: {i.filename}")
            if i.file_size > PACK_MAX_FILE_BYTES:
                raise ValueError(f"{i.filename} is over {PACK_MAX_FILE_BYTES // (1024 * 1024)} MB")
            total += i.file_size
            if total > PACK_MAX_UNPACKED_BYTES:
                raise ValueError(f"the zip unpacks to more than {PACK_MAX_UNPACKED_BYTES // (1024 * 1024)} MB")
        tops = {i.filename.replace("\\", "/").split("/")[0] for i in infos}
        strip = None
        if len(tops) == 1 and all("/" in i.filename.replace("\\", "/") for i in infos):
            strip = tops.pop() + "/"
        for i in infos:
            name = i.filename.replace("\\", "/")
            rel = name[len(strip):] if strip else name
            target = os.path.join(dest, *rel.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(i) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            if (i.external_attr >> 16) & 0o111 or rel.lower().endswith((".sh", ".py")):
                os.chmod(target, 0o755)


def _pack_dir(name):
    return os.path.join(PACKS_DIR, name)


def _pack_meta_path(name):
    return os.path.join(PACKS_DIR, ".meta", name + ".json")


def _pack_runs_dir(name):
    return os.path.join(PACKS_DIR, ".runs", name)


def _pack_load(name):
    if not PACK_NAME_RE.match(name or ""):
        fail(f"'{name}' is not a valid package name")
    try:
        with open(_pack_meta_path(name)) as f:
            rec = json.load(f)
    except (OSError, ValueError):
        fail(f"no loaded package called '{name}'")
    if not os.path.isdir(_pack_dir(name)):
        fail(f"package '{name}' has no files on disk -- upload it again")
    return rec


def _pack_save(rec):
    os.makedirs(os.path.dirname(_pack_meta_path(rec["name"])), exist_ok=True)
    tmp = _pack_meta_path(rec["name"]) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(rec, f)
    os.replace(tmp, _pack_meta_path(rec["name"]))


def _pack_user(user):
    return user if user and user != "-" and PACK_USER_RE.match(user) else "unknown"


def do_pack_upload(filename, user):
    """Zip bytes on stdin. Verified before anything is kept: an unsigned, unknown-signer or altered
    package never lands under packs/<name>/ -- it is deleted with the reason returned."""
    if not PACK_ZIP_NAME_RE.match(filename or ""):
        fail(f"'{filename}' is not a valid package filename (letters/digits/./-/_ and .zip)")
    user = _pack_user(user)
    incoming = os.path.join(PACKS_DIR, ".incoming")
    os.makedirs(incoming, exist_ok=True)
    token = f"{int(time.time())}-{os.urandom(3).hex()}"
    zip_tmp = os.path.join(incoming, token + ".zip")
    dir_tmp = os.path.join(incoming, token)
    size = 0
    h = hashlib.sha256()
    try:
        with open(zip_tmp, "wb") as f:
            while True:
                block = sys.stdin.buffer.read(1024 * 1024)
                if not block:
                    break
                size += len(block)
                if size > PACK_MAX_ZIP_BYTES:
                    raise ValueError(f"the zip is over the {PACK_MAX_ZIP_BYTES // (1024 * 1024)} MB limit")
                h.update(block)
                f.write(block)
        if size == 0:
            raise ValueError("no data received for the upload")
        os.makedirs(dir_tmp)
        try:
            _pack_safe_extract(zip_tmp, dir_tmp)
        except zipfile.BadZipFile:
            raise ValueError("the file is not a zip archive")
        manifest, signer, files, sums_sha = _pack_verify_dir(dir_tmp)
        name = manifest["name"] or re.sub(r"[^a-z0-9_-]", "-", filename[:-4].lower())[:40].strip("-")
        if not PACK_NAME_RE.match(name):
            raise ValueError(f"'{name}' is not a usable package name -- set \"name\" in {PACK_MANIFEST}")
        runs_dir = _pack_runs_dir(name)
        if os.path.isdir(runs_dir) and _pack_running_ids(name):
            raise ValueError(f"package '{name}' has a run in progress -- wait for it or kill it, then load again")
    except ValueError as e:
        shutil.rmtree(dir_tmp, ignore_errors=True)
        try:
            os.remove(zip_tmp)
        except OSError:
            pass
        _pack_audit(f"upload REFUSED '{filename}' by {user}: {e}")
        fail(f"Package refused: {e}")
    # replace an earlier copy of the same package; its run history is kept (lives outside the pack dir)
    final = _pack_dir(name)
    if os.path.isdir(final):
        shutil.rmtree(final)
    os.replace(dir_tmp, final)
    os.makedirs(os.path.join(PACKS_DIR, ".zips"), exist_ok=True)
    os.replace(zip_tmp, os.path.join(PACKS_DIR, ".zips", name + ".zip"))
    rec = dict(manifest)
    rec.update({
        "name": name, "files": [{"path": p, "size": os.path.getsize(os.path.join(final, p))} for p in files],
        "uploaded_at": int(time.time()), "uploaded_by": user, "zip_name": filename, "zip_size": size,
        "zip_sha256": h.hexdigest(), "sums_sha256": sums_sha,
        "signer": os.path.basename(signer), "signer_fingerprint": _pack_fingerprint(signer),
    })
    _pack_save(rec)
    _pack_audit(f"upload '{filename}' by {user}: package '{name}' ({len(files)} files, {size} B, zip sha256 {h.hexdigest()[:12]}) "
                f"signed by {rec['signer']} fp {str(rec['signer_fingerprint'])[:16]}")
    print(json.dumps({"pack": rec}))


def _pack_records():
    meta = os.path.join(PACKS_DIR, ".meta")
    recs = []
    if os.path.isdir(meta):
        for f in sorted(os.listdir(meta)):
            if f.endswith(".json"):
                try:
                    with open(os.path.join(meta, f)) as fh:
                        rec = json.load(fh)
                    if os.path.isdir(_pack_dir(rec["name"])):
                        recs.append(rec)
                except (OSError, ValueError, KeyError):
                    continue
    return recs


def do_pack_list():
    signers = [{"file": os.path.basename(p), "fingerprint": _pack_fingerprint(p)} for p in _pack_signers()]
    print(json.dumps({"packs": _pack_records(), "signers": signers, "signers_dir": PACK_SIGNERS_DIR,
                      "em": EM_IP, "appliance_dir": PACK_APPLIANCE_DIR}))


def do_pack_info(name):
    rec = _pack_load(name)
    folder = _pack_dir(name)
    try:
        _pack_verify_dir(folder)
        rec["verified"], rec["verify_error"] = True, None
    except ValueError as e:
        rec["verified"], rec["verify_error"] = False, str(e)
    entry_path = os.path.join(folder, rec["entry"])
    try:
        with open(entry_path, "rb") as f:
            data = f.read(PACK_ENTRY_TEXT_BYTES + 1)
        rec["entry_text"] = data[:PACK_ENTRY_TEXT_BYTES].decode("utf-8", errors="replace")
        rec["entry_truncated"] = len(data) > PACK_ENTRY_TEXT_BYTES
    except OSError as e:
        rec["entry_text"], rec["entry_truncated"] = f"(cannot read {rec['entry']}: {e})", False
    rec["pack_dir"] = folder
    print(json.dumps({"pack": rec}))


def do_pack_delete(name):
    rec = _pack_load(name)
    if _pack_running_ids(name):
        fail(f"package '{name}' has a run in progress -- wait for it or kill it first")
    shutil.rmtree(_pack_dir(name), ignore_errors=True)
    for p in (_pack_meta_path(name), os.path.join(PACKS_DIR, ".zips", name + ".zip")):
        try:
            os.remove(p)
        except OSError:
            pass
    _pack_audit(f"delete package '{name}' (uploaded by {rec.get('uploaded_by')} at {rec.get('uploaded_at')})")
    print(json.dumps({"ok": True, "name": name}))


def _pack_read_stdin_json():
    try:
        raw = sys.stdin.read(200_000)
        data = json.loads(raw) if raw.strip() else {}
    except ValueError:
        fail("the argument values are not valid JSON")
    if not isinstance(data, dict):
        fail("the argument values must be a JSON object")
    return data


def _pack_check_arg(value, what):
    if not isinstance(value, str):
        fail(f"{what} must be a string")
    if len(value) > PACK_ARG_MAX_LEN:
        fail(f"{what} is longer than {PACK_ARG_MAX_LEN} characters")
    if "\n" in value or "\r" in value or "\x00" in value:
        fail(f"{what} may not contain line breaks")
    return value


def _pack_argv(rec, values, extra, mode):
    """The exact argument vector a run would get: the interpreter, the entry file, then the manifest's
    arguments in order (flagged or positional), then the free-text extra arguments shell-split."""
    if rec["interpreter"] == "python3":
        interp = sys.executable if mode == "em" else "python3"
    else:
        interp = "/bin/" + rec["interpreter"]
    argv = [interp, rec["entry"]]
    if not isinstance(values, dict):
        fail("values must be a JSON object")
    for a in rec["args"]:
        v = _pack_check_arg(values.get(a["name"], a["default"]), f"argument '{a['label']}'")
        if not v.strip():
            if a["required"]:
                fail(f"argument '{a['label']}' is required")
            continue
        if a.get("flag"):
            argv += [a["flag"], v]
        else:
            argv.append(v)
    extra = _pack_check_arg(extra or "", "extra arguments")
    if extra.strip():
        if not rec.get("allow_extra_args", True):
            fail("this package does not take extra arguments")
        try:
            tokens = shlex.split(extra)
        except ValueError as e:
            fail(f"extra arguments: {e}")
        for t in tokens:
            _pack_check_arg(t, "an extra argument")
        argv += tokens
    if len(argv) - 2 > PACK_MAX_ARGS:
        fail(f"more than {PACK_MAX_ARGS} arguments")
    return argv


def _pack_digest(target, name, sums_sha, command):
    return hashlib.sha256("\n".join([target, name, sums_sha, command]).encode()).hexdigest()


def _pack_prepare(name, target):
    """Shared by preview and run: the record, a fresh verification of the files on disk, the target's
    mode, and the manifest's runs_on check."""
    rec = _pack_load(name)
    mode, appliance = resolve_target(target)
    if mode is None:
        fail(f"'{target}' is not a known EM or managed appliance")
    if rec["runs_on"] == "em" and mode != "em":
        fail(f"package '{name}' runs on the EM only (manifest runs_on = em)")
    if rec["runs_on"] == "appliance" and mode != "appliance":
        fail(f"package '{name}' runs on an appliance only (manifest runs_on = appliance)")
    try:
        manifest, signer, files, sums_sha = _pack_verify_dir(_pack_dir(name))
    except ValueError as e:
        _pack_audit(f"verify FAILED for package '{name}' before a run on {target}: {e}")
        fail(f"Refused: package '{name}' no longer verifies ({e}). Load it again.")
    if sums_sha != rec.get("sums_sha256"):
        fail(f"Refused: package '{name}' on disk is not the one that was loaded. Load it again.")
    return rec, mode, appliance, signer, sums_sha


def do_pack_preview(name, target):
    data = _pack_read_stdin_json()
    rec, mode, appliance, signer, sums_sha = _pack_prepare(name, target)
    argv = _pack_argv(rec, data.get("values") or {}, data.get("extra") or "", mode)
    command = " ".join(shlex.quote(x) for x in argv)
    print(json.dumps({
        "name": name, "target": target, "is_em": mode == "em", "argv": argv, "command": command,
        "digest": _pack_digest(target, name, sums_sha, command),
        "signer": os.path.basename(signer), "signer_fingerprint": _pack_fingerprint(signer),
        "timeout_seconds": rec["timeout_seconds"], "outputs": rec["outputs"],
        "runs_in": (f"{_pack_runs_dir(name)}/<run id>/work" if mode == "em"
                    else f"{PACK_APPLIANCE_DIR}/.runs/{name}/<run id>/work"),
        "entry": rec["entry"], "version": rec.get("version", ""),
    }))


def _pack_run_dir(name, run_id):
    return os.path.join(_pack_runs_dir(name), run_id)


def _pack_status_path(name, run_id):
    return os.path.join(_pack_run_dir(name, run_id), "status.json")


def _pack_load_status(name, run_id):
    if not PACK_NAME_RE.match(name or "") or not PACK_RUN_ID_RE.match(run_id or ""):
        fail("invalid package name or run id")
    try:
        with open(_pack_status_path(name, run_id)) as f:
            return json.load(f)
    except (OSError, ValueError):
        fail(f"no run {run_id} for package '{name}'")


def _pack_save_status(st):
    path = _pack_status_path(st["pack"], st["id"])
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.replace(tmp, path)


def _pack_running_ids(name):
    runs_dir = _pack_runs_dir(name)
    if not os.path.isdir(runs_dir):
        return []
    ids = []
    for rid in os.listdir(runs_dir):
        try:
            with open(os.path.join(runs_dir, rid, "status.json")) as f:
                if json.load(f).get("status") == "running":
                    ids.append(rid)
        except (OSError, ValueError):
            continue
    return ids


def _pack_runner_text(st, work_dir, run_dir):
    """runner.sh: records its own pid (it is the process-group leader -- started with setsid /
    start_new_session), runs the command under `timeout` from the pack directory, then writes the
    exit code. 124 = timed out, 137/143 = killed."""
    cmd = " ".join(shlex.quote(x) for x in st["argv"])
    return (
        "#!/bin/bash\n"
        f"echo $$ > {shlex.quote(run_dir)}/pid\n"
        f"cd {shlex.quote(work_dir)} || {{ echo \"cannot cd to {work_dir}\"; echo 1 > {shlex.quote(run_dir)}/rc; exit 1; }}\n"
        f"echo \"[scripts] {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())} start on {st['target']}: {cmd}\"\n"
        f"timeout -k 30 {int(st['timeout_seconds'])} {cmd}\n"
        "rc=$?\n"
        f"echo \"[scripts] $(date -u '+%Y-%m-%d %H:%M:%S UTC') end, exit code $rc\"\n"
        f"echo $rc > {shlex.quote(run_dir)}/rc\n"
    )


def _pack_remote_run_dir(name, run_id):
    return f"{PACK_APPLIANCE_DIR}/.runs/{name}/{run_id}"


def _pack_push_to_appliance(name, appliance, work_dir):
    """Copies the verified packs/<name>/ tree into the run's own work directory on the appliance (tar.gz,
    base64 over the EM's own root SSH trust). Not re-verified on the appliance: it is a byte copy of a
    tree verified a moment ago by _pack_prepare, and the appliance holds no signer keys -- this EM is
    the gate."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(_pack_dir(name), arcname="work")
    b64 = base64.b64encode(buf.getvalue()).decode()
    parent = os.path.dirname(work_dir)
    cmd = (f"rm -rf {shlex.quote(work_dir)} && mkdir -p {shlex.quote(parent)} && "
           f"base64 -d | tar -xzf - -C {shlex.quote(parent)} && echo PUSHED-OK")
    out, err, rc = ssh_appliance(appliance, cmd, timeout=300, input=b64)
    if "PUSHED-OK" not in out:
        fail(f"could not copy the package to {appliance}: {(err or out).strip()[:400] or f'exit code {rc}'}")


PACK_RUNS_KEPT = 30


def _pack_prune_runs(name):
    """Keeps the newest PACK_RUNS_KEPT finished runs of a package (each holds a copy of the tree plus its
    output); older ones go, on this EM and, best effort, on the appliance they ran on."""
    runs_dir = _pack_runs_dir(name)
    if not os.path.isdir(runs_dir):
        return
    finished = []
    for rid in os.listdir(runs_dir):
        try:
            with open(os.path.join(runs_dir, rid, "status.json")) as f:
                st = json.load(f)
            if st.get("status") != "running":
                finished.append((st.get("started_at", 0), rid, st))
        except (OSError, ValueError):
            continue
    finished.sort(reverse=True)
    for _, rid, st in finished[PACK_RUNS_KEPT:]:
        shutil.rmtree(os.path.join(runs_dir, rid), ignore_errors=True)
        if st.get("remote_dir"):
            ssh_appliance(st["target"], f"rm -rf {shlex.quote(st['remote_dir'])}", timeout=30)


def do_pack_run(name, target, digest, user):
    data = _pack_read_stdin_json()
    user = _pack_user(user)
    rec, mode, appliance, signer, sums_sha = _pack_prepare(name, target)
    argv = _pack_argv(rec, data.get("values") or {}, data.get("extra") or "", mode)
    command = " ".join(shlex.quote(x) for x in argv)
    if _pack_digest(target, name, sums_sha, command) != digest:
        fail("Refused: this is not the command that was previewed. Preview again, then run.")
    for rid in _pack_running_ids(name):
        try:
            with open(_pack_status_path(name, rid)) as f:
                if json.load(f).get("target") == target:
                    fail(f"package '{name}' is already running on {target} (run {rid}) -- wait for it or kill it first")
        except (OSError, ValueError):
            continue
    run_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    run_dir = _pack_run_dir(name, run_id)
    os.makedirs(run_dir)
    _pack_prune_runs(name)
    # Every run works in its own copy of the verified tree, never in packs/<name>/ itself: a script that
    # writes beside itself (out/, logs, caches) would otherwise leave unsigned files there and the next
    # verification would rightly refuse the package (found in the 2026-12-11 lab test).
    remote_run_dir = None if mode == "em" else _pack_remote_run_dir(name, run_id)
    work_dir = os.path.join(run_dir, "work") if mode == "em" else f"{remote_run_dir}/work"
    st = {
        "id": run_id, "pack": name, "version": rec.get("version", ""), "target": target, "is_em": mode == "em",
        "argv": argv, "command": command, "timeout_seconds": rec["timeout_seconds"], "outputs": rec["outputs"],
        "signer": os.path.basename(signer), "started_at": int(time.time()), "started_by": user,
        "finished_at": None, "status": "running", "rc": None, "detail": None,
        "remote_dir": remote_run_dir, "work_dir": work_dir,
    }
    _pack_save_status(st)
    if mode == "em":
        shutil.copytree(_pack_dir(name), work_dir, symlinks=False)
        runner = os.path.join(run_dir, "runner.sh")
        with open(runner, "w") as f:
            f.write(_pack_runner_text(st, st["work_dir"], run_dir))
        os.chmod(runner, 0o755)
        log = open(os.path.join(run_dir, "output.log"), "ab")
        try:
            subprocess.Popen(["/bin/bash", runner], stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                             cwd=st["work_dir"], start_new_session=True, close_fds=True)
        finally:
            log.close()
    else:
        _pack_push_to_appliance(name, appliance, work_dir)
        rdir = st["remote_dir"]
        runner_text = _pack_runner_text(st, st["work_dir"], rdir)
        # Two SSH calls, deliberately: writing the runner (stdin) and starting it must not share one
        # command line -- `a && cat > f && setsid ... &` backgrounds the WHOLE and-list, so cat ran in
        # the background with no stdin and left a 0-byte runner.sh (2026-12-11 lab test).
        q = shlex.quote(rdir)
        out, err, rc = ssh_appliance(appliance, f"mkdir -p {q} && cat > {q}/runner.sh && chmod 755 {q}/runner.sh && "
                                                f"test -s {q}/runner.sh && echo WRITTEN-OK", timeout=60, input=runner_text)
        if "WRITTEN-OK" not in out:
            st.update(status="failed", finished_at=int(time.time()), detail=f"could not write the runner on {appliance}: {(err or out).strip()[:400]}")
            _pack_save_status(st)
            _pack_audit(f"run {run_id} package '{name}' on {target} by {user}: START FAILED: {st['detail']}")
            fail(st["detail"])
        cmd = (f"( setsid nohup /bin/bash {q}/runner.sh > {q}/output.log 2>&1 < /dev/null & ) ; "
               f"for i in 1 2 3 4 5 6 7 8 9 10; do test -s {q}/pid && break; sleep 0.5; done; "
               f"test -s {q}/pid && echo STARTED-OK")
        out, err, rc = ssh_appliance(appliance, cmd, timeout=60)
        if "STARTED-OK" not in out:
            st.update(status="failed", finished_at=int(time.time()), detail=f"could not start on {appliance}: {(err or out).strip()[:400]}")
            _pack_save_status(st)
            _pack_audit(f"run {run_id} package '{name}' on {target} by {user}: START FAILED: {st['detail']}")
            fail(st["detail"])
    _pack_audit(f"run {run_id} package '{name}' on {target} by {user}: {command} (timeout {rec['timeout_seconds']}s, signer {st['signer']})")
    print(json.dumps({"run_id": run_id, "status": st}))


def _pack_probe_local(st):
    """(finished?, rc, pid_alive, output_tail) for a run on this EM."""
    run_dir = _pack_run_dir(st["pack"], st["id"])
    rc = None
    try:
        with open(os.path.join(run_dir, "rc")) as f:
            rc = int(f.read().strip())
    except (OSError, ValueError):
        pass
    alive = False
    try:
        with open(os.path.join(run_dir, "pid")) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        alive = True
    except (OSError, ValueError):
        alive = False
    tail = _pack_tail_file(os.path.join(run_dir, "output.log"), PACK_OUTPUT_TAIL_BYTES)
    return rc is not None, rc, alive, tail


def _pack_tail_file(path, nbytes):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > nbytes:
                f.seek(size - nbytes)
            data = f.read()
        text = data.decode("utf-8", errors="replace")
        return ("[... earlier output cut, download the full output ...]\n" + text) if size > nbytes else text
    except OSError:
        return ""


def _pack_probe_remote(st, nbytes=PACK_OUTPUT_TAIL_BYTES):
    rdir = st["remote_dir"]
    cmd = (f"cat {shlex.quote(rdir)}/rc 2>/dev/null; echo '##PACK##'; "
           f"p=$(cat {shlex.quote(rdir)}/pid 2>/dev/null); [ -n \"$p\" ] && kill -0 $p 2>/dev/null && echo alive; echo '##PACK##'; "
           f"s=$(stat -c %s {shlex.quote(rdir)}/output.log 2>/dev/null || echo 0); echo $s; echo '##PACK##'; "
           f"tail -c {int(nbytes)} {shlex.quote(rdir)}/output.log 2>/dev/null")
    out, err, rc = ssh_appliance(st["target"], cmd, timeout=60)
    parts = out.split("##PACK##")
    if len(parts) < 4:
        return None, None, None, f"(could not read the run on {st['target']}: {(err or out).strip()[:300]})"
    rc_text, alive_text, size_text, tail = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].lstrip("\n")
    rcv = int(rc_text) if rc_text.lstrip("-").isdigit() else None
    size = int(size_text) if size_text.isdigit() else 0
    if size > nbytes:
        tail = "[... earlier output cut, download the full output ...]\n" + tail
    return rcv is not None, rcv, alive_text == "alive", tail


def _pack_finish(st, rc, detail=None):
    if rc == 0:
        st["status"] = "complete"
    elif rc == 124:
        st["status"], detail = "failed", detail or f"timed out after {st['timeout_seconds']} s"
    elif rc in (137, 143) or st.get("kill_requested"):
        st["status"], detail = "killed", detail or "killed"
    else:
        st["status"] = "failed"
    st["rc"], st["finished_at"], st["detail"] = rc, int(time.time()), detail
    _pack_save_status(st)
    _pack_audit(f"run {st['id']} package '{st['pack']}' on {st['target']}: {st['status']} rc={rc}"
                f"{' (' + detail + ')' if detail else ''} after {st['finished_at'] - st['started_at']}s")


def _pack_refresh(st, probe=True):
    """Brings a running run's record up to date from its rc/pid files; returns the output tail."""
    if st["status"] != "running":
        if st["is_em"]:
            return _pack_tail_file(os.path.join(_pack_run_dir(st["pack"], st["id"]), "output.log"), PACK_OUTPUT_TAIL_BYTES)
        return _pack_probe_remote(st)[3] if probe else ""
    finished, rc, alive, tail = _pack_probe_local(st) if st["is_em"] else _pack_probe_remote(st)
    if finished is None:
        return tail  # could not reach the appliance this time; stays "running"
    if finished:
        _pack_finish(st, rc)
    elif not alive and time.time() - st["started_at"] > 15:
        _pack_finish(st, -1, "the process ended without writing an exit code")
    return tail


def do_pack_status(name, run_id):
    st = _pack_load_status(name, run_id)
    tail = _pack_refresh(st)
    st["output"] = tail
    st["elapsed"] = (st["finished_at"] or int(time.time())) - st["started_at"]
    print(json.dumps({"run": st}))


def do_pack_kill(name, run_id):
    st = _pack_load_status(name, run_id)
    _pack_refresh(st)
    if st["status"] != "running":
        fail(f"run {run_id} is not running (status {st['status']})")
    st["kill_requested"] = True
    _pack_save_status(st)
    if st["is_em"]:
        try:
            with open(os.path.join(_pack_run_dir(name, run_id), "pid")) as f:
                pid = int(f.read().strip())
            os.killpg(pid, signal.SIGTERM)
            time.sleep(3)
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                pass
        except (OSError, ValueError) as e:
            fail(f"could not kill the run: {e}")
    else:
        rdir = st["remote_dir"]
        cmd = (f"p=$(cat {shlex.quote(rdir)}/pid 2>/dev/null); [ -n \"$p\" ] || {{ echo NO-PID; exit 0; }}; "
               f"kill -TERM -- -$p 2>/dev/null; sleep 3; kill -KILL -- -$p 2>/dev/null; echo KILLED")
        out, err, rc = ssh_appliance(st["target"], cmd, timeout=40)
        if "KILLED" not in out and "NO-PID" not in out:
            fail(f"could not kill the run on {st['target']}: {(err or out).strip()[:300]}")
    _pack_audit(f"run {run_id} package '{name}' on {st['target']}: kill requested")
    time.sleep(1)
    tail = _pack_refresh(st)
    if st["status"] == "running":
        _pack_finish(st, 137, "killed")
    st["output"] = tail
    print(json.dumps({"run": st}))


def do_pack_runs():
    """Newest PACK_RUNS_LISTED runs across every package. Running EM runs are refreshed from their rc
    files here (cheap); running appliance runs are left as recorded until their status is polled."""
    root = os.path.join(PACKS_DIR, ".runs")
    runs = []
    if os.path.isdir(root):
        for name in os.listdir(root):
            for rid in os.listdir(os.path.join(root, name)):
                try:
                    with open(os.path.join(root, name, rid, "status.json")) as f:
                        st = json.load(f)
                except (OSError, ValueError):
                    continue
                if st.get("status") == "running" and st.get("is_em"):
                    _pack_refresh(st)
                st.pop("argv", None)
                runs.append(st)
    runs.sort(key=lambda s: s.get("started_at", 0), reverse=True)
    print(json.dumps({"runs": runs[:PACK_RUNS_LISTED]}))


def do_pack_output(name, run_id):
    st = _pack_load_status(name, run_id)
    if st["is_em"]:
        path = os.path.join(_pack_run_dir(name, run_id), "output.log")
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as f:
                data = f.read(PACK_OUTPUT_FULL_BYTES)
        except OSError as e:
            fail(f"cannot read the output: {e}")
        text, truncated = data.decode("utf-8", errors="replace"), size > PACK_OUTPUT_FULL_BYTES
    else:
        out, err, rc = ssh_appliance(st["target"], f"head -c {PACK_OUTPUT_FULL_BYTES} {shlex.quote(st['remote_dir'])}/output.log; "
                                                   f"echo; echo '##PACK##'; stat -c %s {shlex.quote(st['remote_dir'])}/output.log", timeout=120)
        if "##PACK##" not in out:
            fail(f"cannot read the output on {st['target']}: {(err or out).strip()[:300]}")
        text, size_text = out.rsplit("##PACK##", 1)
        text = text[:-1] if text.endswith("\n") else text
        truncated = size_text.strip().isdigit() and int(size_text.strip()) > PACK_OUTPUT_FULL_BYTES
    print(json.dumps({"text": text, "truncated": truncated, "run": {k: st[k] for k in ("id", "pack", "target", "status", "rc", "started_at", "finished_at", "command")}}))


def do_pack_collect(name, run_id):
    """Zip of the manifest's `outputs` (paths/globs, relative to the pack directory or absolute) as they
    stand now on the box the run happened on -- BEGIN-BINARY stream like pluginlogszip."""
    st = _pack_load_status(name, run_id)
    globs = st.get("outputs") or []
    if not globs:
        fail("this package declares no outputs to collect")
    for g in globs:
        if not PACK_OUTPUT_GLOB_RE.match(g) or ".." in g.split("/"):
            fail(f"output pattern '{g}' is not allowed")
    # the globs are validated above (no spaces, quotes or shell metacharacters beyond * ? [ ]) and are
    # deliberately left unquoted so the shell expands them; a pattern matching nothing is dropped by
    # `shopt -s nullglob` rather than passed through as a literal name
    cmd = (f"cd {shlex.quote(st['work_dir'])} && shopt -s nullglob && set -- {' '.join(globs)} && "
           f"if [ $# -eq 0 ]; then echo NO-MATCH >&2; exit 3; fi && zip -q -r - \"$@\"")
    if st["is_em"]:
        proc = subprocess.Popen(["/bin/bash", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    else:
        resolved = _resolve_target_host(st["target"])
        proc = subprocess.Popen(
            ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "ConnectTimeout=10", f"root@{resolved}", cmd],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    first = proc.stdout.read(4)
    if not first:
        err = proc.stderr.read().decode(errors="replace")
        proc.wait()
        if "NO-MATCH" in err:
            fail("none of the package's output paths exist yet on " + st["target"])
        fail(f"could not build the outputs zip: {err.strip()[:300] or f'exit code {proc.returncode}'}")
    sys.stdout.write("BEGIN-BINARY\n")
    sys.stdout.flush()
    sys.stdout.buffer.write(first)
    shutil.copyfileobj(proc.stdout, sys.stdout.buffer)
    sys.stdout.buffer.flush()
    proc.wait()


def main():
    original = os.environ.get("SSH_ORIGINAL_COMMAND", "")

    m = re.fullmatch(rf"packupload ({PACK_ZIP_NAME_RE.pattern[1:-1]}) (-|{PACK_USER_RE.pattern[1:-1]})", original.strip())
    if m:
        return do_pack_upload(m.group(1), m.group(2))

    if original.strip() == "packlist":
        return do_pack_list()

    if original.strip() == "packruns":
        return do_pack_runs()

    m = re.fullmatch(rf"packinfo ({PACK_NAME_RE.pattern[1:-1]})", original.strip())
    if m:
        return do_pack_info(m.group(1))

    m = re.fullmatch(rf"packdelete ({PACK_NAME_RE.pattern[1:-1]})", original.strip())
    if m:
        return do_pack_delete(m.group(1))

    m = re.fullmatch(rf"packpreview ({PACK_NAME_RE.pattern[1:-1]}) ({TARGET_RE})", original.strip())
    if m:
        return do_pack_preview(m.group(1), m.group(2))

    m = re.fullmatch(rf"packrun ({PACK_NAME_RE.pattern[1:-1]}) ({TARGET_RE}) ([0-9a-f]{{64}}) (-|{PACK_USER_RE.pattern[1:-1]})", original.strip())
    if m:
        return do_pack_run(m.group(1), m.group(2), m.group(3), m.group(4))

    m = re.fullmatch(rf"pack(status|kill|output|collect) ({PACK_NAME_RE.pattern[1:-1]}) ({PACK_RUN_ID_RE.pattern[1:-1]})", original.strip())
    if m:
        return {"status": do_pack_status, "kill": do_pack_kill, "output": do_pack_output, "collect": do_pack_collect}[m.group(1)](m.group(2), m.group(3))

    m = re.fullmatch(rf"lookup ({IP_RE})", original.strip())
    if m:
        return do_lookup(m.group(1))

    m = re.fullmatch(
        rf"debugsetappliance ({TARGET_RE}) ({DEBUGSET_SPEC_RE}) ({CASE_REF_RE.pattern[1:-1]})", original.strip(),
    )
    if m:
        return do_debugsetappliance(m.group(1), m.group(2), None if m.group(3) == "-" else m.group(3))

    m = re.fullmatch(rf"tracelist ({TARGET_RE})", original.strip())
    if m:
        return do_tracelist(m.group(1))

    m = re.fullmatch(rf"tracedefaults ({TARGET_RE})", original.strip())
    if m:
        return do_tracedefaults(m.group(1))

    m = re.fullmatch(rf"traceset ({TARGET_RE}) ({TRACE_CHANGES_RE})", original.strip())
    if m:
        return do_traceset(m.group(1), m.group(2))

    if original.strip() == "appliances":
        return do_appliances()

    if original.strip() == "dbcheck":
        return do_dbcheck()

    if original.strip() == "licenseusage":
        return do_licenseusage()

    m = re.fullmatch(
        rf"techsupporttargetcollect ({TARGET_RE}) (-|{DEBUGSET_PLUGIN_RE}(?:,{DEBUGSET_PLUGIN_RE})*) "
        rf"(\d{{1,4}}[mh]) ({COMPANY_NAME_RE.pattern[1:-1]}) ([01]) ({CASE_REF_RE.pattern[1:-1]})"
        rf"(?: ([01]) ([01]) (-|[a-z_][a-z0-9_]*(?:,[a-z_][a-z0-9_]*)*))?", original.strip(),  # opt: trace_tgz hostinfo_all dbtables (David 2026-10-09)
    )
    if m:
        return do_techsupport_target_collect(
            m.group(1), m.group(2), m.group(3), company=m.group(4), send=(m.group(5) == "1"),
            case_ref=None if m.group(6) == "-" else m.group(6),
            trace_tgz=m.group(7) or 0, hostinfo_all=m.group(8) or 0, dbtables=m.group(9),
        )

    m = re.fullmatch(rf"runshowerrors ({TARGET_RE}) (\d{{1,4}}[mh])", original.strip())
    if m:
        return do_run_show_errors(m.group(1), m.group(2))

    m = re.fullmatch(rf"pluginlist ({TARGET_RE})", original.strip())
    if m:
        return do_pluginlist(m.group(1))

    m = re.fullmatch(rf"databaselist ({TARGET_RE})", original.strip())
    if m:
        return do_databaselist(m.group(1))

    m = re.fullmatch(
        rf"analyzeadm ({TARGET_RE}) (-|/shared/shared/case/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+|"
        rf"{UPLOAD_PATH_RE.pattern[1:-1]}|{MANUAL_STAGING_PATH_RE.pattern[1:-1]}) "
        rf"({ANALYZE_WINDOW_RE}) (-|{IP_RE}(?:,{IP_RE})*) (\d{{1,3}}) (\d{{1,3}}) (\d{{1,4}})",
        original.strip(),
    )
    if m:
        return do_analyzeadm(
            m.group(1), None if m.group(2) == "-" else m.group(2), m.group(3),
            None if m.group(4) == "-" else m.group(4), int(m.group(5)), int(m.group(6)), int(m.group(7)),
        )

    m = re.fullmatch(rf"analyzetap ({TARGET_RE}) ({ANALYZE_WINDOW_RE}|all) (\d{{1,3}}) (\d{{1,2}})", original.strip())
    if m:
        return do_analyzetap(m.group(1), m.group(2), int(m.group(3)), int(m.group(4)))

    m = re.fullmatch(
        rf"pluginlogszip ({TARGET_RE}) ({PLUGIN_NAME_ONLY_RE}(?:,{PLUGIN_NAME_ONLY_RE})*) (\d{{1,10}}):(\d{{1,10}})",
        original.strip(),
    )
    if m:
        return do_pluginlogszip(m.group(1), m.group(2), int(m.group(3)), int(m.group(4)))

    m = re.fullmatch(rf"bundleupload ({UPLOAD_FILENAME_RE.pattern[1:-1]})", original.strip())
    if m:
        return do_bundle_upload(m.group(1))

    m = re.fullmatch(rf"bundleuploadcleanup ({UPLOAD_PATH_RE.pattern[1:-1]})", original.strip())
    if m:
        return do_bundle_upload_cleanup(m.group(1))

    if original.strip() == "bundleuploadlist":
        return do_bundle_upload_list()

    m = re.fullmatch(rf"bundlepartappend ({UPLOAD_FILENAME_RE.pattern[1:-1]}) (\d{{1,2}}) (\d{{1,2}}) (\d{{1,12}})", original.strip())
    if m:
        return do_bundle_part_append(m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)))

    m = re.fullmatch(rf"bundlepartfinish ({UPLOAD_FILENAME_RE.pattern[1:-1]}) (\d{{1,2}})", original.strip())
    if m:
        return do_bundle_part_finish(m.group(1), int(m.group(2)))

    m = re.fullmatch(rf"bundlepartabort ({UPLOAD_FILENAME_RE.pattern[1:-1]})", original.strip())
    if m:
        return do_bundle_part_abort(m.group(1))

    m = re.fullmatch(
        rf"bundleroam (/shared/shared/case/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+|"
        rf"{UPLOAD_PATH_RE.pattern[1:-1]}|{MANUAL_STAGING_PATH_RE.pattern[1:-1]}) ({ROAM_KEY_RE})", original.strip(),
    )
    if m:
        return do_bundleroam(m.group(1), m.group(2))

    _any_bundle = (
        rf"(?:/shared/shared/case/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+|"
        rf"{UPLOAD_PATH_RE.pattern[1:-1]}|{MANUAL_STAGING_PATH_RE.pattern[1:-1]})"
    )
    m = re.fullmatch(
        rf"bundlecorrelate ({_any_bundle}(?:,{_any_bundle})*) (\d{{1,5}}) (\d{{1,5}}) (\d{{1,3}})", original.strip(),
    )
    if m:
        return do_bundlecorrelate(m.group(1).split(","), int(m.group(2)), int(m.group(3)), int(m.group(4)))

    m = re.fullmatch(rf"radiuslive ({TARGET_RE}) (\d{{9,11}}):(\d{{9,11}})", original.strip())
    if m:
        return do_radiuslive(m.group(1), int(m.group(2)), int(m.group(3)))

    m = re.fullmatch(rf"radiusbundle ({_any_bundle})", original.strip())
    if m:
        return do_radiusbundle(m.group(1))

    if original.strip() == "radiusfile":
        return do_radiusfile()

    if original.strip() == "techsupportlogtail":
        return do_techsupport_log_tail()

    if original.strip() == "techsupportlogclear":
        return do_techsupport_log_clear()

    if original.strip() == "lookuplogtail":
        return do_lookup_log_tail()

    if original.strip() == "lookuplogclear":
        return do_lookup_log_clear()

    m = re.fullmatch(
        r"techsupportdownload (/shared/shared/case/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+)",
        original.strip(),
    )
    if m:
        return do_techsupport_download(m.group(1))

    m = re.fullmatch(
        r"techsupportcleanup (/shared/shared/case/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+)",
        original.strip(),
    )
    if m:
        return do_techsupport_cleanup(m.group(1))

    # Trailing case-reference token is always present -- "-" means none,
    # since making it a genuinely optional trailing group made the two
    # verbs' patterns ambiguous to match unambiguously against a plain
    # space-separated command string. One or more comma-separated IPs --
    # both verbs group their relevant plugins by target box themselves,
    # so a single host is just the n=1 case.
    m = re.fullmatch(
        rf"techsupportpreview ({IP_RE}(?:,{IP_RE})*) ({DEBUGSET_LEVEL_RE}) (\d{{1,4}}) "
        rf"({SELECTED_PLUGINS_RE}) ({SELECTED_DBTABLES_RE}) ({COMPANY_TOKEN_RE}) ([01]) ({CASE_REF_RE.pattern[1:-1]})",
        original.strip(),
    )
    if m:
        return do_techsupport_preview(
            m.group(1), m.group(2), int(m.group(3)), m.group(4), m.group(5),
            None if m.group(6) == "-" else m.group(6), m.group(7) == "1",
            None if m.group(8) == "-" else m.group(8),
        )

    m = re.fullmatch(
        rf"techsupportcollect ({IP_RE}(?:,{IP_RE})*) (\d{{1,4}}) ({SELECTED_PLUGINS_RE}) "
        rf"({SELECTED_DBTABLES_RE}) ({COMPANY_TOKEN_RE}) ([01]) ({CASE_REF_RE.pattern[1:-1]})"
        rf"(?: ([01]))?",  # optional: trace_tgz (Enhanced Trace in the single-appliance panel, David 2026-10-09)
        original.strip(),
    )
    if m:
        return do_techsupport_collect(
            m.group(1), int(m.group(2)), m.group(3), m.group(4),
            None if m.group(5) == "-" else m.group(5), m.group(6) == "1",
            None if m.group(7) == "-" else m.group(7),
            trace_tgz=(m.group(8) == "1"),
        )

    m = re.fullmatch(
        rf"techsupportwindowappliance ({TARGET_RE}) (\d{{1,10}}):(\d{{1,10}}) "
        rf"({DEBUGSET_PLUGIN_RE}(?:,{DEBUGSET_PLUGIN_RE})*) ({CASE_REF_RE.pattern[1:-1]})",
        original.strip(),
    )
    if m:
        return do_techsupport_window_appliance(
            m.group(1), int(m.group(2)), int(m.group(3)), m.group(4),
            None if m.group(5) == "-" else m.group(5),
        )

    m = re.fullmatch(
        rf"techsupportempreview (\d{{1,4}}[mh]) ({COMPANY_TOKEN_RE}) ([01]) ({CASE_REF_RE.pattern[1:-1]})",
        original.strip(),
    )
    if m:
        return do_techsupport_em_preview(
            m.group(1), None if m.group(2) == "-" else m.group(2), m.group(3) == "1",
            None if m.group(4) == "-" else m.group(4),
        )

    m = re.fullmatch(
        rf"techsupportem (\d{{1,4}}[mh]) ({COMPANY_TOKEN_RE}) ([01]) ({CASE_REF_RE.pattern[1:-1]})", original.strip(),
    )
    if m:
        return do_techsupport_em(
            m.group(1), None if m.group(2) == "-" else m.group(2), m.group(3) == "1",
            None if m.group(4) == "-" else m.group(4),
        )

    if original.strip() == "policytree":
        return do_policytree()

    m = re.fullmatch(rf"lastchecked ({IP_RE})", original.strip())
    if m:
        return do_lastchecked(m.group(1))

    m = re.fullmatch(rf"matched ({IP_RE}) (\d{{1,4}}[hdw])", original.strip())
    if m:
        return do_matched(m.group(1), m.group(2))

    m = re.fullmatch(rf"roaming ({IP_RE}) (\d{{1,2}}d)", original.strip())
    if m:
        return do_roaming(m.group(1), m.group(2))

    m = re.fullmatch(rf"history ({IP_RE}) (\d{{1,4}}[hdw])", original.strip())
    if m:
        return do_history(m.group(1), m.group(2))

    m = re.fullmatch(rf"rawfields ({IP_RE})", original.strip())
    if m:
        return do_rawfields(m.group(1))

    m = re.fullmatch(rf"hostinfo ({IP_RE})", original.strip())
    if m:
        return do_hostinfo(m.group(1))

    m = re.fullmatch(rf"arplist ({IP_RE})", original.strip())
    if m:
        return do_arplist(m.group(1))

    m = re.fullmatch(rf"admtapstatus ({TARGET_RE})", original.strip())
    if m:
        return do_admtap_status(m.group(1))

    m = re.fullmatch(rf"admtappreview ({TARGET_RE})", original.strip())
    if m:
        return do_admtap_preview(m.group(1))

    m = re.fullmatch(rf"admtapapply ({TARGET_RE}) ({ADMTAP_DIGEST_RE})", original.strip())
    if m:
        return do_admtap_apply(m.group(1), m.group(2))

    m = re.fullmatch(rf"admtaprestart ({TARGET_RE}) ({ADMTAP_DIGEST_RE})", original.strip())
    if m:
        return do_admtap_restart(m.group(1), m.group(2))

    m = re.fullmatch(rf"cleanupscan ({TARGET_RE})", original.strip())
    if m:
        return do_cleanup_scan(m.group(1))

    m = re.fullmatch(rf"cleanuppreview ({TARGET_RE}) ({CLEANUP_IDS_RE})", original.strip())
    if m:
        return do_cleanup_preview(m.group(1), m.group(2))

    m = re.fullmatch(rf"cleanuprun ({TARGET_RE}) ({CLEANUP_IDS_RE}) ({CLEANUP_DIGEST_RE})", original.strip())
    if m:
        return do_cleanup_run(m.group(1), m.group(2), m.group(3))

    if original.strip() == "getadmincidr":
        return do_get_admin_cidr()

    m = re.fullmatch(rf"setadmincidr ({CIDR_RE.pattern[1:-1]})", original.strip())
    if m:
        return do_set_admin_cidr(m.group(1))

    fail(
        "rejected: command did not match an allowed pattern "
        "(lookup <ip> | debugsetappliance <target> <plugin:level:minutes,...> <case_ref> | "
        "tracelist <target> | tracedefaults <target> | traceset <target> <category:on|off:level,...> | "
        "techsupportpreview <ip,ip,...> <level> <minutes> <selected_plugins> <selected_dbtables> <company> "
        "<send> <case_ref> | "
        "techsupportcollect <ip,ip,...> <minutes> <selected_plugins> <selected_dbtables> <company> <send> "
        "<case_ref> | "
        "techsupportwindowappliance <target> <start>:<end> <plugin,...> <case_ref> | "
        "techsupportempreview <N>m|h <company> <send> <case_ref> | techsupportem <N>m|h <company> <send> <case_ref> | "
        "techsupportlogtail | techsupportlogclear | "
        "lookuplogtail | lookuplogclear | "
        "techsupportdownload </shared/shared/case/.../.../...> | "
        "techsupportcleanup </shared/shared/case/.../.../...> | "
        "policytree | "
        "lastchecked <ip> | matched <ip> <N>h|d|w | history <ip> <N>h|d|w | roaming <ip> <N>d | rawfields <ip> | hostinfo <ip> | "
        "arplist <ip> | appliances | runshowerrors <target> <N>m|h | "
        "pluginlist <target> | "
        "analyzeadm <target> <bundle|-> <window> <switch_filter|-> <top_n> <spike_n> <stale_days> | "
        "analyzetap <target> <window|all> <top_n> <history_days> | dbcheck | licenseusage | "
        "pluginlogszip <target> <plugin,...> <start>:<end> | "
        "bundleupload <filename> | bundleuploadcleanup <path> | bundleuploadlist | "
        "bundlepartappend <filename> <index> <count> <size> | bundlepartfinish <filename> <count> | bundlepartabort <filename> | "
        "bundlecorrelate <path>[,<path>...] <gap_s> <context_s> <top_n> | bundleroam <path> <mac|ip> | "
        "radiuslive <target> <start>:<end> | radiusbundle <path> | radiusfile (log on stdin) | "
        "admtapstatus <target> | admtappreview <target> (values on stdin) | admtapapply <target> <digest> | admtaprestart <target> <digest> | "
        "cleanupscan <target> | cleanuppreview <target> <item,...> | cleanuprun <target> <item,...> <digest> | "
        "packupload <zip> <user> (zip on stdin) | packlist | packinfo <name> | packdelete <name> | "
        "packpreview <name> <target> (values on stdin) | packrun <name> <target> <digest> <user> (values on stdin) | "
        "packstatus <name> <run> | packkill <name> <run> | packruns | packoutput <name> <run> | packcollect <name> <run> | "
        "getadmincidr | setadmincidr <cidr>)",
        code=2,
    )


if __name__ == "__main__":
    main()

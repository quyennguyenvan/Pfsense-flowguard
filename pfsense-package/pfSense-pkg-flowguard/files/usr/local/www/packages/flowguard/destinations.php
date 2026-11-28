<?php
/*
 * destinations.php - remote addresses, who owns them, and Block / Unblock.
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Actions (all POST, CSRF protected by pfSense):
 *  - rdns:  one PTR query to the firewall's resolver for one public address.
 *  - rdap:  ask the address registry (RDAP, via IANA's official bootstrap) who holds
 *           up to 10 selected public addresses and cache the answer 30 days. Only the
 *           address being asked about leaves the firewall; it goes to IANA/registry
 *           servers over HTTPS. Never automatic.
 *  - block / unblock: change the pfSense block list (alias FLOWGUARD_BLOCKLIST + two
 *           floating rules) immediately. Needs the privilege
 *           "WebCfg - Services: FlowGuard block list"; private, gateway, DNS, interface
 *           and your own addresses are always refused. See blocklist.inc.
 *  - rep:   AbuseIPDB reputation for up to 10 selected public addresses (needs the Intelligence
 *           privilege and a stored key; cached 24 h; counted against a daily limit). Never automatic.
 *  - preview: what blocking the selected addresses would affect. Changes nothing.
 * Country (owner) is the registration country in the registry record, not a measured physical
 * location. The GeoIP column, when a database is installed, is a local estimate of where the
 * address is used; no address leaves the firewall for it.
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');
require_once('/usr/local/pkg/flowguard/resolver.inc');

$range = fg_range_param(isset($_GET['range']) ? $_GET['range'] : null);
$nowMs = fg_now_ms();
$since = intdiv($nowMs, 1000) - fg_ranges()[$range];
$ip = isset($_GET['ip']) ? fg_ip_param($_GET['ip']) : null;
$msg = '';
$msgHtml = '';
$msgClass = 'info';
$canBlock = fg_can_block();
$canAdmin = fg_can_admin();
$geo = flowguard_geo();
$abuse = flowguard_abuse_client();
$hasKey = $abuse->keyState()['present'];

if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
	if ($_POST['action'] === 'rdns') {
		$pip = isset($_POST['ip']) ? fg_ip_param($_POST['ip']) : null;
		if ($pip === null) {
			$msg = gettext('Invalid address.');
			$msgClass = 'danger';
		} elseif (FlowGuardNet::classify(FlowGuardNet::parse($pip)) !== FlowGuardNet::PUBLIC_) {
			$msg = gettext('Reverse DNS is only looked up for public addresses.');
			$msgClass = 'warning';
		} else {
			$name = @gethostbyaddr($pip);
			$clean = ($name !== false && $name !== $pip) ? flowguard_clean_hostname($name) : null;
			try {
				$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
				if ($w !== null) {
					$w->saveReverseDns($pip, $clean, $nowMs);
					$w->close();
				}
				$msg = $clean !== null ? sprintf(gettext('Reverse DNS: %s'), $clean) : gettext('No reverse DNS name was found.');
			} catch (Throwable $e) {
				$msg = gettext('Could not store the answer (database busy?). Try again.');
				$msgClass = 'danger';
			}
			$ip = $pip;
		}
	} elseif ($_POST['action'] === 'rdap') {
		$list = fg_ip_list_request();
		$public = array();
		foreach ($list as $c) {
			if (FlowGuardNet::classify(FlowGuardNet::parse($c)) === FlowGuardNet::PUBLIC_) {
				$public[] = $c;
			}
		}
		if (!$public) {
			$msg = gettext('Select at least one public address. Private and reserved addresses are not looked up.');
			$msgClass = 'warning';
		} else {
			$public = array_slice($public, 0, 10);
			$done = 0;
			$failed = array();
			try {
				$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
				$client = flowguard_rdap_client();
				$deadline = microtime(true) + 45;
				foreach ($public as $c) {
					if (microtime(true) > $deadline) {
						break;
					}
					$r = $client->lookup($c);
					if ($w !== null) {
						$w->saveRdap($c, $r, fg_now_ms());
					}
					if ($r['status'] === 'ok') {
						$done++;
					} else {
						$failed[] = $c . ' (' . (isset($r['message']) ? $r['message'] : $r['status']) . ')';
					}
				}
				if ($w !== null) {
					$w->close();
				}
				$msg = sprintf(gettext('Registry lookup finished: %1$d of %2$d address(es) answered.'), $done, count($public));
				if ($failed) {
					$msg .= ' ' . implode('; ', $failed);
					$msgClass = 'warning';
				} else {
					$msgClass = 'success';
				}
			} catch (Throwable $e) {
				$msg = gettext('The registry lookup failed unexpectedly.');
				$msgClass = 'danger';
			}
			if (isset($_POST['ip']) && fg_ip_param($_POST['ip']) !== null) {
				$ip = fg_ip_param($_POST['ip']);
			}
		}
	} elseif ($_POST['action'] === 'rep') {
		if (!$canAdmin) {
			$msg = gettext('Your account may not use AbuseIPDB (privilege "WebCfg - Services: FlowGuard intelligence settings").');
			$msgClass = 'danger';
		} elseif (!$hasKey) {
			$msg = gettext('No AbuseIPDB key is stored. Add it on the Intelligence tab first.');
			$msgClass = 'warning';
		} else {
			$public = array();
			foreach (fg_ip_list_request() as $c) {
				if (FlowGuardNet::classify(FlowGuardNet::parse($c)) === FlowGuardNet::PUBLIC_) {
					$public[] = $c;
				}
			}
			$public = array_slice($public, 0, FlowGuardAbuse::MAX_PER_REQUEST);
			if (!$public) {
				$msg = gettext('Select at least one public address. Private and reserved addresses are never sent anywhere.');
				$msgClass = 'warning';
			} else {
				try {
					$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
					if ($w === null) {
						throw new RuntimeException('no database');
					}
					$cached = $w->intelligenceMap($public, $nowMs);
					$done = 0;
					$skipped = 0;
					$problems = array();
					$deadline = microtime(true) + 45;
					foreach ($public as $c) {
						if (isset($cached[$c]) && $cached[$c]['abuse'] !== null && $cached[$c]['abuse']['status'] === 'ok') {
							$skipped++;
							continue;
						}
						if (microtime(true) > $deadline) {
							$problems[] = gettext('stopped after 45 seconds');
							break;
						}
						if ($w->usageToday('abuseipdb', fg_now_ms()) >= FlowGuardAbuse::DAILY_SOFT_LIMIT) {
							$problems[] = sprintf(gettext('FlowGuard stops at %d checks a day to stay under the AbuseIPDB free limit'), FlowGuardAbuse::DAILY_SOFT_LIMIT);
							break;
						}
						$r = $abuse->check($c);
						if ($r['status'] === 'ok') {
							$w->usageBump('abuseipdb', fg_now_ms());
							$w->saveReputation($c, $r, fg_now_ms());
							$done++;
						} else {
							$problems[] = $c . ': ' . $r['message'];
							if ($r['status'] === 'limited') {
								break;
							}
						}
					}
					$w->close();
					$msg = sprintf(gettext('Reputation check finished: %1$d checked, %2$d already cached.'), $done, $skipped);
					if ($problems) {
						$msg .= ' ' . implode('; ', $problems);
						$msgClass = 'warning';
					} else {
						$msgClass = 'success';
					}
				} catch (Throwable $e) {
					$msg = gettext('The reputation check failed unexpectedly.');
					$msgClass = 'danger';
				}
			}
			if (isset($_POST['ip']) && fg_ip_param($_POST['ip']) !== null) {
				$ip = fg_ip_param($_POST['ip']);
			}
		}
	} else {
		$r = fg_firewall_post($nowMs);
		if ($r !== null) {
			list($msgClass, $msgHtml) = $r;
			if (isset($_POST['ip']) && fg_ip_param($_POST['ip']) !== null) {
				$ip = fg_ip_param($_POST['ip']);
			}
		}
	}
}

$pgtitle = array(gettext('Services'), gettext('FlowGuard'), gettext('Destinations'));
include('head.inc');
fg_tabs('destinations');
if ($msgHtml !== '') {
	print_info_box($msgHtml, $msgClass, '');
} elseif ($msg !== '') {
	print_info_box(htmlspecialchars($msg), $msgClass, '');
}

$store = fg_open_reader();
if ($store === null) {
	fg_no_data_notice();
	include('foot.inc');
	exit;
}
$active = $store->activeBlocks();
if ($ip !== null):
	$class = FlowGuardNet::classify(FlowGuardNet::parse($ip));
	$hosts = $store->destinationHosts($ip, $since, 100);
	$rd = $store->reverseDns($ip);
	$im = $store->intelligenceMap(array($ip), $nowMs);
	$rdap = isset($im[$ip]) ? $im[$ip]['rdap'] : null;
	$extra = ($rdap !== null && $rdap['payload_json'] !== '') ? json_decode($rdap['payload_json'], true) : array();
	$extra = is_array($extra) ? $extra : array();
	$isBlocked = isset($active[$ip]);
	list($repText, $repClass) = fg_rep_text(isset($im[$ip]) ? $im[$ip] : null);
	$abuseRow = isset($im[$ip]) ? $im[$ip]['abuse'] : null;
	$abuseExtra = ($abuseRow !== null && $abuseRow['payload_json'] !== '') ? json_decode($abuseRow['payload_json'], true) : array();
	$abuseExtra = is_array($abuseExtra) ? $abuseExtra : array();
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Destination')?> <?=fg_h($ip)?><?php if ($isBlocked): ?> <span class="label label-danger"><?=gettext('Blocked')?></span><?php endif; ?></h2></div>
	<div class="panel-body">
		<table class="table table-condensed">
			<tr><th><?=gettext('Address class')?></th><td><?=fg_h($class)?></td>
			<th><?=gettext('Reverse DNS')?></th><td><?php
				if ($rd === null) { echo fg_h('Not looked up'); }
				elseif ($rd['status'] === 'ok') { echo fg_h($rd['reverse_dns']); }
				else { echo fg_h('No name found'); } ?></td></tr>
<?php if ($rdap === null): ?>
			<tr><th><?=gettext('Owner / country')?></th><td colspan="3"><?=gettext('Not looked up yet. Press "Look up owner / country".')?></td></tr>
<?php elseif ($rdap['status'] !== 'ok'): ?>
			<tr><th><?=gettext('Owner / country')?></th><td colspan="3"><?=fg_h(isset($extra['message']) ? $extra['message'] : gettext('The registry gave no answer.'))?> (<?=fg_h(fg_time($rdap['fetched_at_ms']))?>)</td></tr>
<?php else: ?>
			<tr><th><?=gettext('Country (registered)')?></th><td><?=fg_h(($rdap['country'] !== null && $rdap['country'] !== '') ? $rdap['country'] : 'Unknown')?><?php if (!empty($extra['region'])): ?>, <?=fg_h($extra['region'])?><?php endif; ?></td>
			<th><?=gettext('Organisation')?></th><td><?=fg_h(($rdap['organization'] !== null && $rdap['organization'] !== '') ? $rdap['organization'] : 'Unknown')?></td></tr>
			<tr><th><?=gettext('Network range')?></th><td><?=fg_h($rdap['network_range'] === null || $rdap['network_range'] === '' ? 'Unknown' : $rdap['network_range'])?></td>
			<th><?=gettext('Network name')?></th><td><?=fg_h(isset($extra['name']) ? $extra['name'] : 'Unknown')?><?php if (!empty($extra['handle'])): ?> (<?=fg_h($extra['handle'])?>)<?php endif; ?></td></tr>
			<tr><th><?=gettext('Registry')?></th><td><?=fg_h($rdap['registry'] === null || $rdap['registry'] === '' ? 'Unknown' : $rdap['registry'])?></td>
			<th><?=gettext('Abuse contact')?></th><td><?=fg_h($rdap['abuse_contact'] === null || $rdap['abuse_contact'] === '' ? 'Not published' : $rdap['abuse_contact'])?></td></tr>
			<tr><td colspan="4" class="text-muted"><?=gettext('From the address registry (RDAP), fetched')?> <?=fg_h(fg_time($rdap['fetched_at_ms']))?>. <?=gettext('This is where the address block is registered, not a measured physical location: companies often use a block outside the country where it is registered.')?></td></tr>
<?php endif; ?>
			<tr><th><?=gettext('GeoIP country (estimate)')?></th><td><?=fg_h(fg_geo_text($geo, $ip))?></td>
			<th><?=gettext('AbuseIPDB reputation')?></th><td><?php if ($repClass !== ''): ?><span class="label label-<?=fg_h($repClass)?>"><?=fg_h($repText)?></span><?php else: ?><?=fg_h($repText)?><?php endif; ?><?php if ($abuseRow !== null && $abuseRow['status'] === 'ok'): ?> &mdash; <?=fg_h(sprintf(gettext('%d report(s)'), isset($abuseExtra['total_reports']) ? $abuseExtra['total_reports'] : 0))?><?php if (!empty($abuseExtra['last_reported'])): ?>, <?=gettext('last')?> <?=fg_h($abuseExtra['last_reported'])?><?php endif; ?><?php if (!empty($abuseExtra['usage_type'])): ?>, <?=fg_h($abuseExtra['usage_type'])?><?php endif; ?><?php endif; ?></td></tr>
<?php if ($abuseRow !== null && $abuseRow['status'] === 'ok'): ?>
			<tr><td colspan="4" class="text-muted"><?=gettext('Abuse confidence reported by the AbuseIPDB community (fetched')?> <?=fg_h(fg_time($abuseRow['fetched_at_ms']))?>). <?=gettext('It is a signal for a human to weigh, not a verdict: shared hosting and CGNAT addresses collect reports about other users.')?></td></tr>
<?php endif; ?>
<?php if ($isBlocked): ?>
			<tr><th><?=gettext('Blocked')?></th><td colspan="3"><?=fg_h(fg_time($active[$ip]['blocked_at_ms']))?> <?=gettext('by')?> <?=fg_h($active[$ip]['blocked_by'])?> &mdash; <?=fg_h($active[$ip]['reason'])?><?php if ($active[$ip]['expires_at_ms'] !== null): ?> (<?=gettext('lifted automatically at')?> <?=fg_h(fg_time($active[$ip]['expires_at_ms']))?>)<?php endif; ?></td></tr>
<?php endif; ?>
		</table>
<?php if ($class === FlowGuardNet::PUBLIC_): ?>
		<form method="post" action="/packages/flowguard/destinations.php?ip=<?=fg_h(rawurlencode($ip))?>" class="form-inline">
			<input type="hidden" name="ip" value="<?=fg_h($ip)?>">
			<button type="submit" name="action" value="rdns" class="btn btn-sm btn-default"><i class="fa-solid fa-magnifying-glass icon-embed-btn"></i><?=gettext('Look up reverse DNS')?></button>
			<button type="submit" name="action" value="rdap" class="btn btn-sm btn-info"><i class="fa-solid fa-earth-americas icon-embed-btn"></i><?=gettext('Look up owner / country')?></button>
<?php if ($canAdmin && $hasKey): ?>
			<button type="submit" name="action" value="rep" class="btn btn-sm btn-info"><i class="fa-solid fa-shield-halved icon-embed-btn"></i><?=gettext('Check reputation')?></button>
<?php endif; ?>
<?php if (!$isBlocked): ?>
			<button type="submit" name="action" value="preview" class="btn btn-sm btn-default"><i class="fa-solid fa-eye icon-embed-btn"></i><?=gettext('Preview impact')?></button>
<?php endif; ?>
<?php if ($canBlock && !$isBlocked): ?>
			<input type="text" name="reason" maxlength="200" class="form-control input-sm" placeholder="<?=gettext('Reason (optional)')?>">
			<?=fg_duration_select()?>
			<button type="submit" name="action" value="block" class="btn btn-sm btn-danger" onclick="return confirm('<?=gettext('Block this address on the firewall now?')?>');"><i class="fa-solid fa-ban icon-embed-btn"></i><?=gettext('Block')?></button>
<?php elseif ($canBlock && $isBlocked): ?>
			<button type="submit" name="action" value="unblock" class="btn btn-sm btn-success"><i class="fa-solid fa-lock-open icon-embed-btn"></i><?=gettext('Unblock')?></button>
<?php endif; ?>
			<span class="text-muted"><?=gettext('The owner lookup sends only this address to IANA and the registry over HTTPS.')?><?php if ($canAdmin && $hasKey): ?> <?=gettext('Check reputation sends it to AbuseIPDB.')?><?php endif; ?></span>
		</form>
<?php else: ?>
		<p class="text-muted"><?=gettext('Only public Internet addresses can be looked up or blocked.')?></p>
<?php endif; ?>
		<form method="get" class="form-inline"><input type="hidden" name="ip" value="<?=fg_h($ip)?>">
			<label>Range&nbsp;</label><?=fg_range_select($range)?></form>
		<h3><?=gettext('LAN hosts talking to it')?></h3>
		<div class="table-responsive"><table class="table table-striped table-condensed">
			<thead><tr><th><?=gettext('Host')?></th><th><?=gettext('Proto')?></th><th><?=gettext('Port')?></th><th><?=gettext('Sent')?></th><th><?=gettext('Received')?></th><th><?=gettext('Conversations')?></th><th><?=gettext('First seen')?></th><th><?=gettext('Last seen')?></th></tr></thead>
			<tbody>
<?php foreach ($hosts as $r): ?>
				<tr><td><?=fg_link_host($r['ip'])?></td><td><?=fg_h(fg_proto_name($r['protocol']))?></td><td><?=fg_h($r['port'])?></td><td><?=fg_h(fg_bytes($r['sent']))?></td><td><?=fg_h(fg_bytes($r['recv']))?></td><td><?=fg_h(fg_num($r['flows']))?></td><td><?=fg_h(fg_time($r['first_ms']))?></td><td><?=fg_h(fg_time($r['last_ms']))?></td></tr>
<?php endforeach; if (!$hosts): ?>
				<tr><td colspan="8" class="text-center"><?=gettext('No data in this range.')?></td></tr>
<?php endif; ?>
			</tbody></table></div>
		<a href="/packages/flowguard/flows.php?dst=<?=fg_h(rawurlencode($ip))?>"><?=gettext('Show raw conversations with this destination')?></a>
<?php if ($geo !== null) { echo fg_attribution_html(); } ?>
	</div>
</div>
<?php else:
	$dests = $store->topDestinations($since, 200);
	$ips = array();
	foreach ($dests as $r) {
		$ips[] = $r['ip'];
	}
	$im = $store->intelligenceMap($ips, $nowMs);
	echo fg_select_all_script();
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Destinations')?></h2></div>
	<div class="panel-body">
		<form method="get" class="form-inline"><label>Range&nbsp;</label><?=fg_range_select($range)?></form>
		<form method="post" action="/packages/flowguard/destinations.php?range=<?=fg_h(rawurlencode($range))?>">
		<p>
			<button type="submit" name="action" value="rdap" class="btn btn-sm btn-info"><i class="fa-solid fa-earth-americas icon-embed-btn"></i><?=gettext('Look up owner / country of selected')?></button>
<?php if ($canAdmin && $hasKey): ?>
			<button type="submit" name="action" value="rep" class="btn btn-sm btn-info"><i class="fa-solid fa-shield-halved icon-embed-btn"></i><?=gettext('Check reputation of selected')?></button>
<?php endif; ?>
			<button type="submit" name="action" value="preview" class="btn btn-sm btn-default"><i class="fa-solid fa-eye icon-embed-btn"></i><?=gettext('Preview impact of selected')?></button>
<?php if ($canBlock): ?>
			<input type="text" name="reason" maxlength="200" class="form-control input-sm" placeholder="<?=gettext('Reason (optional)')?>">
			<?=fg_duration_select()?>
			<button type="submit" name="action" value="block" class="btn btn-sm btn-danger" onclick="return confirm('<?=gettext('Block the selected addresses on the firewall now?')?>');"><i class="fa-solid fa-ban icon-embed-btn"></i><?=gettext('Block selected')?></button>
			<button type="submit" name="action" value="unblock" class="btn btn-sm btn-success"><i class="fa-solid fa-lock-open icon-embed-btn"></i><?=gettext('Unblock selected')?></button>
			<a href="/packages/flowguard/blocked.php" class="btn btn-sm btn-default"><?=gettext('Blocked list')?> (<?=fg_h(count($active))?>)</a>
<?php else: ?>
			<span class="text-muted"><?=gettext('Blocking needs the privilege "WebCfg - Services: FlowGuard block list".')?></span>
<?php endif; ?>
		</p>
		<p class="text-muted"><?=gettext('Select addresses with the boxes. Owner look-ups send only the selected public addresses (at most 10 at a time) to IANA and the address registry; reputation checks (optional, need an AbuseIPDB key) send them to AbuseIPDB. Country is where the address block is registered, not a measured location. Private addresses, the firewall\'s own addresses, gateways, DNS servers and your own address cannot be blocked.')?></p>
		<div class="table-responsive"><table class="table table-striped table-hover table-condensed">
			<thead><tr><th><input type="checkbox" onclick="fgToggleAll(this)" title="<?=gettext('Select all')?>"></th><th><?=gettext('Destination')?></th><th><?=gettext('Country (owner)')?></th><?php if ($geo !== null): ?><th><?=gettext('GeoIP')?></th><?php endif; ?><th><?=gettext('Organisation')?></th><th><?=gettext('Reverse DNS')?></th><th><?=gettext('Reputation')?></th><th><?=gettext('Hosts')?></th><th><?=gettext('Sent')?></th><th><?=gettext('Received')?></th><th><?=gettext('Conversations')?></th><th title="<?=gettext('Last time a LAN host exchanged traffic with this destination in the selected range')?>"><?=gettext('Last connect')?></th><th><?=gettext('Status')?></th></tr></thead>
			<tbody>
<?php foreach ($dests as $r):
	$isPublic = FlowGuardNet::classify(FlowGuardNet::parse($r['ip'])) === FlowGuardNet::PUBLIC_;
	list($cc, $org, ) = fg_intel_text(isset($im[$r['ip']]) ? $im[$r['ip']] : null);
	list($repText, $repClass) = fg_rep_text(isset($im[$r['ip']]) ? $im[$r['ip']] : null);
?>
				<tr><td><input type="checkbox" name="ips[]" value="<?=fg_h($r['ip'])?>"<?=$isPublic ? '' : ' disabled'?>></td><td><?=fg_link_dest($r['ip'])?></td><td><?=fg_h($cc)?></td><?php if ($geo !== null): ?><td><?=fg_h($isPublic ? fg_geo_text($geo, $r['ip']) : '')?></td><?php endif; ?><td><?=fg_h($org)?></td><td><?=fg_h($r['rdns'] === null ? 'Unknown' : $r['rdns'])?></td><td><?php if ($repClass !== ''): ?><span class="label label-<?=fg_h($repClass)?>"><?=fg_h($repText)?></span><?php else: ?><?=fg_h($isPublic ? $repText : '')?><?php endif; ?></td><td><?=fg_h(fg_num($r['hosts']))?></td><td><?=fg_h(fg_bytes($r['sent']))?></td><td><?=fg_h(fg_bytes($r['recv']))?></td><td><?=fg_h(fg_num($r['flows']))?></td><td><?=fg_h(fg_time($r['last_ms']))?></td><td><?php if (isset($active[$r['ip']])): ?><span class="label label-danger"><?=gettext('Blocked')?></span><?php endif; ?></td></tr>
<?php endforeach; if (!$dests): ?>
				<tr><td colspan="<?=$geo !== null ? 13 : 12?>" class="text-center"><?=gettext('No data in this range.')?></td></tr>
<?php endif; ?>
			</tbody></table></div>
		</form>
<?php if ($geo !== null) { echo fg_attribution_html(); } ?>
	</div>
</div>
<?php endif;
$store->close();
include('foot.inc');

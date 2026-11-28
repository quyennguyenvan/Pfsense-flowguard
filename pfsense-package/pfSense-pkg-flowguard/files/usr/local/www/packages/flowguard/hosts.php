<?php
/*
 * hosts.php - LAN hosts and per-host detail.
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Read-only, except that the destinations of one host can be selected and blocked
 * (same Block action and safeguards as destinations.php; see blocklist.inc).
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');

$range = fg_range_param(isset($_GET['range']) ? $_GET['range'] : null);
$nowMs = fg_now_ms();
$since = intdiv($nowMs, 1000) - fg_ranges()[$range];
$ip = isset($_GET['ip']) ? fg_ip_param($_GET['ip']) : null;
$canBlock = fg_can_block();
$fw = fg_firewall_post($nowMs);

$pgtitle = array(gettext('Services'), gettext('FlowGuard'), gettext('Hosts'));
include('head.inc');
fg_tabs('hosts');
if ($fw !== null) {
	print_info_box($fw[1], $fw[0], '');
}

$store = fg_open_reader();
if ($store === null) {
	fg_no_data_notice();
	include('foot.inc');
	exit;
}
if ($ip !== null):
	$host = $store->hostRow($ip);
	$dests = $store->hostDestinations($ip, $since, 100);
	$active = $store->activeBlocks();
	echo fg_select_all_script();
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Host')?> <?=fg_h($ip)?></h2></div>
	<div class="panel-body">
<?php if ($host === null): ?>
		<p><?=gettext('This address has not been seen as a LAN client.')?></p>
<?php else: ?>
		<table class="table table-condensed">
			<tr><th><?=gettext('Name')?></th><td><?=fg_h($host['hostname'] === null ? 'Unknown' : $host['hostname'])?></td>
			<th><?=gettext('MAC address')?></th><td><?=fg_h($host['mac_address'] === null ? 'Unknown' : $host['mac_address'])?></td>
			<th><?=gettext('Interface')?></th><td><?=fg_h($host['observation_interface'])?></td></tr>
			<tr><th><?=gettext('First seen')?></th><td><?=fg_h(fg_time($host['first_seen_ms']))?></td>
			<th><?=gettext('Last seen')?></th><td><?=fg_h(fg_time($host['last_seen_ms']))?></td>
			<th><?=gettext('Lifetime totals')?></th><td><?=fg_h(fg_bytes($host['total_bytes_sent']))?> sent / <?=fg_h(fg_bytes($host['total_bytes_received']))?> received (since first seen, <?=fg_h(fg_num($host['total_flows']))?> conversations)</td></tr>
		</table>
<?php endif; ?>
		<form method="get" class="form-inline"><input type="hidden" name="ip" value="<?=fg_h($ip)?>">
			<label>Range&nbsp;</label><?=fg_range_select($range)?></form>
		<h3><?=gettext('Destinations')?></h3>
		<form method="post" action="/packages/flowguard/hosts.php?ip=<?=fg_h(rawurlencode($ip))?>&amp;range=<?=fg_h(rawurlencode($range))?>">
<?php if ($canBlock): ?>
		<p>
			<input type="text" name="reason" maxlength="200" class="form-control input-sm" placeholder="<?=gettext('Reason (optional)')?>">
			<?=fg_duration_select()?>
			<button type="submit" name="action" value="preview" class="btn btn-sm btn-default"><i class="fa-solid fa-eye icon-embed-btn"></i><?=gettext('Preview impact of selected')?></button>
			<button type="submit" name="action" value="block" class="btn btn-sm btn-danger" onclick="return confirm('<?=gettext('Block the selected addresses on the firewall now?')?>');"><i class="fa-solid fa-ban icon-embed-btn"></i><?=gettext('Block selected')?></button>
			<button type="submit" name="action" value="unblock" class="btn btn-sm btn-success"><i class="fa-solid fa-lock-open icon-embed-btn"></i><?=gettext('Unblock selected')?></button>
			<a href="/packages/flowguard/blocked.php" class="btn btn-sm btn-default"><?=gettext('Blocked list')?> (<?=fg_h(count($active))?>)</a>
		</p>
<?php endif; ?>
		<div class="table-responsive"><table class="table table-striped table-condensed">
			<thead><tr><th><input type="checkbox" onclick="fgToggleAll(this)" title="<?=gettext('Select all')?>"></th><th><?=gettext('Destination')?></th><th><?=gettext('Proto')?></th><th><?=gettext('Port')?></th><th><?=gettext('Sent')?></th><th><?=gettext('Received')?></th><th><?=gettext('Conversations')?></th><th><?=gettext('Last seen')?></th></tr></thead>
			<tbody>
<?php foreach ($dests as $r):
	$isPublic = FlowGuardNet::classify(FlowGuardNet::parse($r['ip'])) === FlowGuardNet::PUBLIC_; ?>
				<tr><td><input type="checkbox" name="ips[]" value="<?=fg_h($r['ip'])?>"<?=$isPublic ? '' : ' disabled'?>></td><td><?=fg_link_dest($r['ip'])?><?php if (isset($active[$r['ip']])): ?> <span class="label label-danger"><?=gettext('Blocked')?></span><?php endif; ?></td><td><?=fg_h(fg_proto_name($r['protocol']))?></td><td><?=fg_h($r['port'])?></td><td><?=fg_h(fg_bytes($r['sent']))?></td><td><?=fg_h(fg_bytes($r['recv']))?></td><td><?=fg_h(fg_num($r['flows']))?></td><td><?=fg_h(fg_time($r['last_ms']))?></td></tr>
<?php endforeach; if (!$dests): ?>
				<tr><td colspan="8" class="text-center"><?=gettext('No data in this range.')?></td></tr>
<?php endif; ?>
			</tbody></table></div>
		</form>
		<a href="/packages/flowguard/flows.php?src=<?=fg_h(rawurlencode($ip))?>"><?=gettext('Show raw conversations of this host')?></a>
	</div>
</div>
<?php else:
	$hosts = $store->topHosts($since, 200);
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Hosts')?></h2></div>
	<div class="panel-body">
		<form method="get" class="form-inline"><label>Range&nbsp;</label><?=fg_range_select($range)?></form>
		<div class="table-responsive"><table class="table table-striped table-hover table-condensed">
			<thead><tr><th><?=gettext('Host')?></th><th><?=gettext('Name')?></th><th><?=gettext('MAC address')?></th><th><?=gettext('Sent')?></th><th><?=gettext('Received')?></th><th><?=gettext('Conversations')?></th><th><?=gettext('Destinations')?></th></tr></thead>
			<tbody>
<?php foreach ($hosts as $r): ?>
				<tr><td><?=fg_link_host($r['ip'])?></td><td><?=fg_h($r['hostname'] === null ? 'Unknown' : $r['hostname'])?></td><td><?=fg_h($r['mac'] === null ? 'Unknown' : $r['mac'])?></td><td><?=fg_h(fg_bytes($r['sent']))?></td><td><?=fg_h(fg_bytes($r['recv']))?></td><td><?=fg_h(fg_num($r['flows']))?></td><td><?=fg_h(fg_num($r['dests']))?></td></tr>
<?php endforeach; if (!$hosts): ?>
				<tr><td colspan="7" class="text-center"><?=gettext('No data in this range.')?></td></tr>
<?php endif; ?>
			</tbody></table></div>
		<p class="text-muted"><?=gettext('Names and MAC addresses come from the firewall ARP table and DHCP leases when available; otherwise they show as Unknown.')?></p>
	</div>
</div>
<?php endif;
$store->close();
include('foot.inc');

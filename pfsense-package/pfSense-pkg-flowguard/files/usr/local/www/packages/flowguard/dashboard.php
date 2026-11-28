<?php
/*
 * dashboard.php - FlowGuard dashboard (read-only).
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');

$range = fg_range_param(isset($_GET['range']) ? $_GET['range'] : null);
$secs = fg_ranges()[$range];
$nowMs = fg_now_ms();
$since = intdiv($nowMs, 1000) - $secs;

$pgtitle = array(gettext('Services'), gettext('FlowGuard'), gettext('Dashboard'));
include('head.inc');
fg_tabs('dashboard');

$store = fg_open_reader();
if ($store === null) {
	fg_no_data_notice();
	include('foot.inc');
	exit;
}
$sum = $store->summary($since);
$series = $store->hourlySeries($since);
$ifs = $store->interfaceTotals($since);
$hosts = $store->topHosts($since, 10);
$dests = $store->topDestinations($since, 10);
list($state, $detail) = fg_collector_status($store->healthRows(), $nowMs, flowguard_daemon_running());
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Overview')?></h2></div>
	<div class="panel-body">
		<form method="get" class="form-inline">
			<label for="range"><?=gettext('Time range')?>&nbsp;</label><?=fg_range_select($range)?>
			<noscript><button type="submit" class="btn btn-sm btn-primary"><?=gettext('Show')?></button></noscript>
		</form>
		<p>
			<span class="label label-<?=fg_state_class($state)?>"><?=fg_h($state)?></span>
			<?=fg_h($detail)?> &middot;
			<?=gettext('last flow')?>: <?=fg_h(fg_age($sum['last_flow_ms'], $nowMs))?>
		</p>
		<table class="table table-condensed">
			<tr>
				<th><?=gettext('Sent by LAN hosts')?></th><td><?=fg_h(fg_bytes($sum['sent']))?></td>
				<th><?=gettext('Received by LAN hosts')?></th><td><?=fg_h(fg_bytes($sum['recv']))?></td>
				<th><?=gettext('Conversations')?></th><td><?=fg_h(fg_num($sum['flows']))?></td>
				<th><?=gettext('Active hosts')?></th><td><?=fg_h(fg_num($sum['hosts']))?></td>
				<th><?=gettext('Destinations')?></th><td><?=fg_h(fg_num($sum['dests']))?></td>
			</tr>
		</table>
		<?=fg_svg_bars($series)?>
		<p class="text-muted"><?=gettext('Hourly totals: red = sent by LAN hosts, blue = received. Counted once, from the LAN interfaces only. Windows start at a whole hour.')?></p>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Per interface (observation points)')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-condensed">
			<thead><tr><th><?=gettext('Interface')?></th><th><?=gettext('Role')?></th><th><?=gettext('Flows')?></th><th><?=gettext('Sent')?></th><th><?=gettext('Received')?></th></tr></thead>
			<tbody>
<?php foreach ($ifs as $r): ?>
				<tr><td><?=fg_h($r['iface'])?></td><td><?=fg_h($r['role'])?></td><td><?=fg_h(fg_num($r['flows']))?></td><td><?=fg_h(fg_bytes($r['sent']))?></td><td><?=fg_h(fg_bytes($r['recv']))?></td></tr>
<?php endforeach; if (!$ifs): ?>
				<tr><td colspan="5" class="text-center"><?=gettext('No data in this range.')?></td></tr>
<?php endif; ?>
			</tbody>
		</table>
		<p class="text-muted"><?=gettext('Each interface sees the same traffic from its own side (WAN rows are after NAT). Do not add the rows together.')?></p>
	</div>
</div>

<div class="row">
<div class="col-md-6">
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Top hosts')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-condensed">
			<thead><tr><th><?=gettext('Host')?></th><th><?=gettext('Name')?></th><th><?=gettext('Sent')?></th><th><?=gettext('Received')?></th></tr></thead>
			<tbody>
<?php foreach ($hosts as $r): ?>
				<tr><td><?=fg_link_host($r['ip'])?></td><td><?=fg_h($r['hostname'] === null ? 'Unknown' : $r['hostname'])?></td><td><?=fg_h(fg_bytes($r['sent']))?></td><td><?=fg_h(fg_bytes($r['recv']))?></td></tr>
<?php endforeach; if (!$hosts): ?>
				<tr><td colspan="4" class="text-center"><?=gettext('No data in this range.')?></td></tr>
<?php endif; ?>
			</tbody>
		</table>
	</div>
</div>
</div>
<div class="col-md-6">
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Top destinations')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-condensed">
			<thead><tr><th><?=gettext('Destination')?></th><th><?=gettext('Hosts')?></th><th><?=gettext('Sent')?></th><th><?=gettext('Received')?></th></tr></thead>
			<tbody>
<?php foreach ($dests as $r): ?>
				<tr><td><?=fg_link_dest($r['ip'])?></td><td><?=fg_h(fg_num($r['hosts']))?></td><td><?=fg_h(fg_bytes($r['sent']))?></td><td><?=fg_h(fg_bytes($r['recv']))?></td></tr>
<?php endforeach; if (!$dests): ?>
				<tr><td colspan="4" class="text-center"><?=gettext('No data in this range.')?></td></tr>
<?php endif; ?>
			</tbody>
		</table>
	</div>
</div>
</div>
</div>
<?php
$store->close();
include('foot.inc');

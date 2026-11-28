<?php
/*
 * status.php - what FlowGuard is doing and what is missing (read-only).
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');

$nowMs = fg_now_ms();
$pgtitle = array(gettext('Services'), gettext('FlowGuard'), gettext('Status'));
include('head.inc');
fg_tabs('status');

$settings = flowguard_get_settings();
list($cfg, $warnings) = flowguard_current_runtime();
$running = flowguard_daemon_running();
$store = fg_open_reader();
$health = $store === null ? array() : $store->healthRows();
list($state, $detail) = fg_collector_status($health, $nowMs, $running);
$dbBytes = is_file(FLOWGUARD_DB_FILE) ? (int)filesize(FLOWGUARD_DB_FILE) + (int)@filesize(FLOWGUARD_DB_FILE . '-wal') : 0;
$free = @disk_free_space(FLOWGUARD_DB_DIR);
$total = @disk_total_space(FLOWGUARD_DB_DIR);
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Collector')?></h2></div>
	<div class="panel-body">
		<p><span class="label label-<?=fg_state_class($state)?>"><?=fg_h($state)?></span> <?=fg_h($detail)?></p>
		<table class="table table-condensed">
			<tr><th><?=gettext('Enabled')?></th><td><?=fg_h($settings['enable'] === 'on' ? 'yes' : 'no')?></td>
			<th><?=gettext('Daemon')?></th><td><?=fg_h($running ? 'running' : 'not running')?></td>
			<th><?=gettext('Listening on')?></th><td><?=fg_h(FLOWGUARD_LISTEN_HOST . ':' . $cfg['listen_port'])?> (UDP)</td></tr>
			<tr><th><?=gettext('Database')?></th><td><?=fg_h(FLOWGUARD_DB_FILE)?></td>
			<th><?=gettext('Size')?></th><td><?=fg_h(fg_bytes($dbBytes))?> / <?=fg_h((int)$cfg['max_db_mb'])?> MB cap</td>
			<th><?=gettext('Disk free')?></th><td><?=fg_h($free === false ? 'Unknown' : fg_bytes($free))?> of <?=fg_h($total === false ? 'Unknown' : fg_bytes($total))?></td></tr>
		</table>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Interface mapping (softflowd index to role)')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-condensed">
			<thead><tr><th><?=gettext('Index')?></th><th><?=gettext('Interface')?></th><th><?=gettext('Device')?></th><th><?=gettext('Role')?></th><th><?=gettext('Local addresses')?></th></tr></thead>
			<tbody>
<?php foreach ($cfg['views'] as $idx => $v): ?>
				<tr><td><?=fg_h($idx)?></td><td><?=fg_h($v['interface'])?></td><td><?=fg_h($v['real'])?></td><td><?=fg_h($v['role'])?></td><td><?=fg_h(implode(', ', $v['local_addresses']))?></td></tr>
<?php endforeach; if (!$cfg['views']): ?>
				<tr><td colspan="5" class="text-center"><?=gettext('No interface mapped: configure Services > softflowd first.')?></td></tr>
<?php endif; ?>
			</tbody>
		</table>
		<p class="text-muted"><?=gettext('LAN networks')?>: <?=fg_h($cfg['lan_networks'] ? implode(', ', $cfg['lan_networks']) : 'none')?></p>
	</div>
</div>
<?php if ($warnings): ?>
<div class="panel panel-warning">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Things to fix')?></h2></div>
	<div class="panel-body"><ul>
<?php foreach ($warnings as $w): ?>
		<li><?=fg_h($w)?></li>
<?php endforeach; ?>
	</ul></div>
</div>
<?php endif; ?>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Internal counters')?></h2></div>
	<div class="panel-body table-responsive">
<?php foreach ($health as $h):
	$m = json_decode($h['metrics_json'], true);
	if (!is_array($m)) { $m = array(); } ?>
		<h4><?=fg_h($h['component'])?> &middot; <?=fg_h($h['status'])?> &middot; <?=fg_h(fg_age($h['checked_at_ms'], $nowMs))?></h4>
		<pre><?=fg_h(json_encode($m, JSON_PRETTY_PRINT))?></pre>
<?php endforeach; if (!$health): ?>
		<p><?=gettext('The collector has not reported yet.')?></p>
<?php endif; ?>
		<p class="text-muted"><?=gettext('unmapped_ifindex > 0 means softflowd sent flows with an interface index that is not in the mapping above. decode_errors > 0 means datagrams were malformed or of an unsupported export version.')?></p>
	</div>
</div>
<?php
if ($store !== null) {
	$store->close();
}
include('foot.inc');

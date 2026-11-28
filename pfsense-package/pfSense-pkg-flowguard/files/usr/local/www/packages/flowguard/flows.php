<?php
/*
 * flows.php - raw conversation search with CSV export (read-only).
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Every filter is parsed by a strict fg_*_param function and reaches SQL only as
 * a bound parameter; the sort column is chosen from a fixed list.
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');

const FG_PAGE_SIZE = 100;
const FG_EXPORT_MAX = 5000;

$range = fg_range_param(isset($_GET['range']) ? $_GET['range'] : null, '24h');
$nowMs = fg_now_ms();
$f = array('since_ms' => $nowMs - fg_ranges()[$range] * 1000);
$q = array('range' => $range);
foreach (array('src', 'dst') as $k) {
	if (isset($_GET[$k]) && $_GET[$k] !== '') {
		$ip = fg_ip_param($_GET[$k]);
		if ($ip !== null) {
			$f[$k] = $ip;
			$q[$k] = $ip;
		}
	}
}
if (isset($_GET['port']) && $_GET['port'] !== '') {
	$f['port'] = fg_int_param($_GET['port'], 0, 65535, -1);
	if ($f['port'] === -1) {
		unset($f['port']);
	} else {
		$q['port'] = $f['port'];
	}
}
if (isset($_GET['proto']) && $_GET['proto'] !== '') {
	$f['proto'] = fg_int_param($_GET['proto'], 0, 255, -1);
	if ($f['proto'] === -1) {
		unset($f['proto']);
	} else {
		$q['proto'] = $f['proto'];
	}
}
$dir = fg_enum_param(isset($_GET['direction']) ? $_GET['direction'] : '', array('outbound', 'inbound', 'lan_to_lan', 'other'), '');
if ($dir !== '') {
	$f['direction'] = $dir;
	$q['direction'] = $dir;
}
$pair = fg_enum_param(isset($_GET['pairing']) ? $_GET['pairing'] : '', array('paired', 'single_direction'), '');
if ($pair !== '') {
	$f['pairing'] = $pair;
	$q['pairing'] = $pair;
}
$ifaceFilter = '';
if (isset($_GET['iface']) && is_string($_GET['iface']) && preg_match('/\A[A-Za-z0-9_ .-]{1,32}\z/', $_GET['iface'])) {
	$f['iface'] = $_GET['iface'];
	$q['iface'] = $_GET['iface'];
	$ifaceFilter = $_GET['iface'];
}
$sort = fg_enum_param(isset($_GET['sort']) ? $_GET['sort'] : '', array('time', 'bytes', 'sent', 'recv', 'src', 'dst'), 'time');
$desc = !(isset($_GET['order']) && $_GET['order'] === 'asc');
$q['sort'] = $sort;
$q['order'] = $desc ? 'desc' : 'asc';
$page = fg_int_param(isset($_GET['page']) ? $_GET['page'] : '0', 0, 100000, 0);

$store = fg_open_reader();

if ($store !== null && isset($_GET['export']) && $_GET['export'] === 'csv') {
	header('Content-Type: text/csv; charset=utf-8');
	header('Content-Disposition: attachment; filename="flowguard-flows.csv"');
	echo fg_csv_line(array('start_utc', 'interface', 'role', 'client', 'client_port', 'remote', 'remote_port',
	    'protocol', 'bytes_sent_client_to_remote', 'bytes_received_remote_to_client', 'direction', 'pairing', 'time_approx'));
	foreach ($store->flows($f, $sort, $desc, FG_EXPORT_MAX, 0) as $r) {
		echo fg_csv_line(array(fg_time($r['flow_start_ms']), $r['observation_interface'], $r['observation_role'],
		    $r['source_ip'], $r['source_port'], $r['destination_ip'], $r['destination_port'],
		    fg_proto_name($r['protocol']), $r['bytes_sent'], $r['bytes_received'], $r['direction'],
		    $r['pairing_status'], $r['time_approx']));
	}
	$store->close();
	exit;
}

$pgtitle = array(gettext('Services'), gettext('FlowGuard'), gettext('Flows'));
include('head.inc');
fg_tabs('flows');

if ($store === null) {
	fg_no_data_notice();
	include('foot.inc');
	exit;
}
$rows = $store->flows($f, $sort, $desc, FG_PAGE_SIZE + 1, $page * FG_PAGE_SIZE);
$more = count($rows) > FG_PAGE_SIZE;
$rows = array_slice($rows, 0, FG_PAGE_SIZE);

function fg_flow_url(array $q, array $over = array()) {
	return '/packages/flowguard/flows.php?' . http_build_query(array_merge($q, $over));
}
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Filter')?></h2></div>
	<div class="panel-body">
		<form method="get" class="form-inline">
			<label>Range&nbsp;</label><?=fg_range_select($range)?>
			<input class="form-control" name="src" placeholder="client IP" value="<?=fg_h(isset($q['src']) ? $q['src'] : '')?>">
			<input class="form-control" name="dst" placeholder="remote IP" value="<?=fg_h(isset($q['dst']) ? $q['dst'] : '')?>">
			<input class="form-control" name="port" size="6" placeholder="remote port" value="<?=fg_h(isset($q['port']) ? $q['port'] : '')?>">
			<input class="form-control" name="proto" size="4" placeholder="proto" value="<?=fg_h(isset($q['proto']) ? $q['proto'] : '')?>">
			<input class="form-control" name="iface" size="10" placeholder="interface" value="<?=fg_h($ifaceFilter)?>">
			<select name="direction" class="form-control">
<?php foreach (array('' => 'any direction', 'outbound' => 'outbound', 'inbound' => 'inbound', 'lan_to_lan' => 'LAN to LAN', 'other' => 'other') as $k => $label): ?>
				<option value="<?=fg_h($k)?>"<?=($dir === $k ? ' selected' : '')?>><?=fg_h($label)?></option>
<?php endforeach; ?>
			</select>
			<select name="pairing" class="form-control">
<?php foreach (array('' => 'any pairing', 'paired' => 'paired', 'single_direction' => 'one direction only') as $k => $label): ?>
				<option value="<?=fg_h($k)?>"<?=($pair === $k ? ' selected' : '')?>><?=fg_h($label)?></option>
<?php endforeach; ?>
			</select>
			<button class="btn btn-primary" type="submit"><i class="fa-solid fa-search icon-embed-btn"></i><?=gettext('Search')?></button>
			<a class="btn btn-default" href="<?=fg_h(fg_flow_url($q, array('export' => 'csv')))?>"><i class="fa-solid fa-download icon-embed-btn"></i><?=gettext('CSV (max 5000 rows)')?></a>
		</form>
	</div>
</div>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Conversations')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-striped table-hover table-condensed">
			<thead><tr>
<?php foreach (array('time' => 'Start (local time)', 'src' => 'Client', 'dst' => 'Remote', 'sent' => 'Sent (client to remote)', 'recv' => 'Received (remote to client)') as $k => $label):
	$o = ($sort === $k && $desc) ? 'asc' : 'desc'; ?>
				<th><a href="<?=fg_h(fg_flow_url($q, array('sort' => $k, 'order' => $o, 'page' => 0)))?>"><?=fg_h($label)?></a></th>
<?php endforeach; ?>
				<th><?=gettext('Proto')?></th><th><?=gettext('Interface')?></th><th><?=gettext('Direction')?></th><th><?=gettext('Pairing')?></th><th><?=gettext('Hint')?></th>
			</tr></thead>
			<tbody>
<?php foreach ($rows as $r): ?>
				<tr>
					<td><?=fg_h(fg_time($r['flow_start_ms']))?><?=($r['time_approx'] ? ' <span title="time approximated from export time">~</span>' : '')?></td>
					<td><?=fg_link_host($r['source_ip'])?>:<?=fg_h($r['source_port'])?></td>
					<td><?=fg_link_dest($r['destination_ip'])?>:<?=fg_h($r['destination_port'])?></td>
					<td><?=fg_h(fg_bytes($r['bytes_sent']))?></td>
					<td><?=fg_h(fg_bytes($r['bytes_received']))?></td>
					<td><?=fg_h(fg_proto_name($r['protocol']))?></td>
					<td><?=fg_h($r['observation_interface'])?></td>
					<td><?=fg_h($r['direction'])?></td>
					<td><?=fg_h($r['pairing_status'])?></td>
					<td><?=fg_h($r['application_hint'])?></td>
				</tr>
<?php endforeach; if (!$rows): ?>
				<tr><td colspan="10" class="text-center"><?=gettext('No conversations match.')?></td></tr>
<?php endif; ?>
			</tbody>
		</table>
		<p>
<?php if ($page > 0): ?><a class="btn btn-default btn-sm" href="<?=fg_h(fg_flow_url($q, array('page' => $page - 1)))?>">&laquo; <?=gettext('Newer')?></a><?php endif; ?>
<?php if ($more): ?><a class="btn btn-default btn-sm" href="<?=fg_h(fg_flow_url($q, array('page' => $page + 1)))?>"><?=gettext('Older')?> &raquo;</a><?php endif; ?>
		</p>
		<p class="text-muted"><?=gettext('"Hint" is derived from the remote port number only; it is not proof of the application. "~" = the exporter clock was unusable and the export time was used. Rows for the WAN interfaces show the same traffic after NAT and are not added to host totals.')?></p>
	</div>
</div>
<?php
$store->close();
include('foot.inc');

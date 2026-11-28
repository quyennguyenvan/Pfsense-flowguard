<?php
/*
 * audit.php - audit trail (read-only view).
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Firewall actions (block, unblock, Emergency Disable, re-apply) from the
 * Blocked and Destinations pages are recorded here with the user and address.
 * Entries are append-only (see storage.inc).
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');

$pgtitle = array(gettext('Services'), gettext('FlowGuard'), gettext('Audit'));
include('head.inc');
fg_tabs('audit');
$store = fg_open_reader();
if ($store === null) {
	fg_no_data_notice();
	include('foot.inc');
	exit;
}
$rows = $store->auditRows(200);
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Audit log')?></h2></div>
	<div class="panel-body table-responsive">
		<p class="text-muted"><?=gettext('Firewall actions (block, unblock, Emergency Disable, re-apply) are recorded here. FlowGuard changes nothing else in the firewall.')?></p>
		<table class="table table-striped table-condensed">
			<thead><tr><th><?=gettext('Time')?></th><th><?=gettext('User')?></th><th><?=gettext('Action')?></th><th><?=gettext('Mode')?></th><th><?=gettext('Source')?></th><th><?=gettext('Destination')?></th><th><?=gettext('Result')?></th><th><?=gettext('Reason')?></th></tr></thead>
			<tbody>
<?php foreach ($rows as $r): ?>
				<tr><td><?=fg_h(fg_time($r['occurred_at_ms']))?></td><td><?=fg_h($r['actor'])?> (<?=fg_h($r['actor_ip'])?>)</td><td><?=fg_h($r['action'])?></td><td><?=fg_h($r['mode'])?></td><td><?=fg_h($r['source_ip'])?></td><td><?=fg_h($r['destination_ip'])?></td><td><?=fg_h($r['firewall_result'])?></td><td><?=fg_h($r['reason'])?></td></tr>
<?php endforeach; if (!$rows): ?>
				<tr><td colspan="8" class="text-center"><?=gettext('No entries.')?></td></tr>
<?php endif; ?>
			</tbody>
		</table>
	</div>
</div>
<?php
$store->close();
include('foot.inc');

<?php
/*
 * alerts.php - anomaly signals (Phase 8, first slice).
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * An alert is a prompt to investigate, never a verdict. The only action here is
 * changing the alert's own status (POST, CSRF protected). Nothing is blocked.
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');

$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['alert_id'], $_POST['status'])) {
	$id = (is_string($_POST['alert_id']) && preg_match('/\A[0-9a-f-]{36}\z/', $_POST['alert_id'])) ? $_POST['alert_id'] : null;
	$st = fg_enum_param($_POST['status'], array('acknowledged', 'closed', 'open'), null);
	if ($id !== null && $st !== null) {
		try {
			$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
			if ($w !== null) {
				$w->setAlertStatus($id, $st, fg_now_ms());
				$w->close();
				$msg = gettext('Alert updated.');
			}
		} catch (Throwable $e) {
			$msg = gettext('Could not update the alert (database busy?).');
		}
	}
}

$pgtitle = array(gettext('Services'), gettext('FlowGuard'), gettext('Alerts'));
include('head.inc');
fg_tabs('alerts');
if ($msg !== '') {
	print_info_box(htmlspecialchars($msg), 'info', '');
}
$store = fg_open_reader();
if ($store === null) {
	fg_no_data_notice();
	include('foot.inc');
	exit;
}
$filter = fg_enum_param(isset($_GET['status']) ? $_GET['status'] : '', array('open', 'acknowledged', 'closed'), '');
$rows = $store->alerts($filter, 200);
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Alerts')?></h2></div>
	<div class="panel-body">
		<p class="text-muted"><?=gettext('Alerts are signals to investigate, not proof of anything, and FlowGuard never blocks anything because of them. Inbound rules name the public address that sent traffic into the LAN.')?></p>
		<p>
			<a href="?status=open" class="btn btn-xs btn-default"><?=gettext('Open')?></a>
			<a href="?status=acknowledged" class="btn btn-xs btn-default"><?=gettext('Acknowledged')?></a>
			<a href="?status=closed" class="btn btn-xs btn-default"><?=gettext('Closed')?></a>
			<a href="?" class="btn btn-xs btn-default"><?=gettext('All')?></a>
		</p>
<?php foreach ($rows as $r): ?>
		<div class="panel panel-<?=($r['severity'] === 'high' || $r['severity'] === 'critical' ? 'danger' : 'warning')?>">
			<div class="panel-heading"><?=fg_h($r['severity'])?> &middot; <?=fg_h($r['rule_name'])?> &middot; <?=fg_link_host($r['source_ip'])?> &middot; <?=fg_h(fg_time($r['created_at_ms']))?> &middot; <em><?=fg_h($r['status'])?></em></div>
			<div class="panel-body">
				<p><strong><?=gettext('Observed')?>:</strong> <?=fg_h($r['observed_behavior'])?></p>
				<p><strong><?=gettext('Baseline')?>:</strong> <code><?=fg_h($r['baseline_json'])?></code></p>
				<p><strong><?=gettext('What to check')?>:</strong> <?=fg_h($r['recommended_steps'])?></p>
<?php if ($r['status'] === 'open'): ?>
				<form method="post" action="/packages/flowguard/alerts.php" class="form-inline">
					<input type="hidden" name="alert_id" value="<?=fg_h($r['alert_id'])?>">
					<button class="btn btn-xs btn-default" name="status" value="acknowledged" type="submit"><?=gettext('Acknowledge')?></button>
					<button class="btn btn-xs btn-default" name="status" value="closed" type="submit"><?=gettext('Close')?></button>
				</form>
<?php endif; ?>
			</div>
		</div>
<?php endforeach; if (!$rows): ?>
		<p><?=gettext('No alerts.')?></p>
<?php endif; ?>
	</div>
</div>
<?php
$store->close();
include('foot.inc');

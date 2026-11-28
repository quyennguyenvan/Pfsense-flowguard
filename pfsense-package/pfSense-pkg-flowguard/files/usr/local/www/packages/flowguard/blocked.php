<?php
/*
 * blocked.php - the block list: what FlowGuard has blocked, and how to undo it.
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Needs the privilege "WebCfg - Services: FlowGuard block list" (ADR-024).
 * Shows, side by side, FlowGuard's own record and what the firewall really holds
 * (alias in config.xml, the two floating rules, the live packet-filter table), so a
 * difference (for example after a configuration restore) is visible.
 * Actions (POST, CSRF protected): block an address or a whole network typed here
 * (optionally for a limited time), preview what a block would affect, unblock selected
 * entries, Re-apply (write FlowGuard's record back to the firewall), and
 * Emergency Disable (remove FlowGuard's rules and empty both aliases).
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');

$nowMs = fg_now_ms();
$canBlock = fg_can_block();
$msgHtml = '';
$msgClass = 'info';

if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
	if (in_array($_POST['action'], array('emergency', 'resync'), true)) {
		if (!$canBlock) {
			$msgClass = 'danger';
			$msgHtml = fg_h(gettext('Your account may not change the block list.'));
		} else {
			try {
				$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
				if ($w === null) {
					$msgClass = 'danger';
					$msgHtml = fg_h(gettext('The FlowGuard database is not available. Nothing was changed.'));
				} else {
					$bl = new FlowGuardBlocklist(flowguard_blocklist_env());
					if ($_POST['action'] === 'emergency') {
						$res = $bl->emergencyDisable($w, flowguard_admin_actor(), $nowMs);
						list($msgClass, $msgHtml) = fg_firewall_message($res, gettext('released by Emergency Disable'), 'unblock');
					} else {
						$res = $bl->resync($w, flowguard_admin_actor(), $nowMs);
						list($msgClass, $msgHtml) = fg_firewall_message($res, gettext('re-applied'), 'resync');
					}
					$w->close();
				}
			} catch (Throwable $e) {
				log_error('FlowGuard: block list operation failed: ' . $e->getMessage());
				$msgClass = 'danger';
				$msgHtml = fg_h(gettext('The operation failed unexpectedly. Check the system log; the firewall may be partly changed.'));
			}
		}
	} else {
		$r = fg_firewall_post($nowMs);
		if ($r !== null) {
			list($msgClass, $msgHtml) = $r;
		}
	}
}

$pgtitle = array(gettext('Services'), gettext('FlowGuard'), gettext('Blocked'));
include('head.inc');
fg_tabs('blocked');
if ($msgHtml !== '') {
	print_info_box($msgHtml, $msgClass, '');
}

$store = fg_open_reader();
if ($store === null) {
	fg_no_data_notice();
	include('foot.inc');
	exit;
}
$active = $store->activeBlocks();
$history = $store->blockHistory(100);
$im = $store->intelligenceMap(array_keys($active), $nowMs);
try {
	$bl = new FlowGuardBlocklist(flowguard_blocklist_env());
	$st = $bl->status(array_keys($active));
} catch (Throwable $e) {
	$st = null;
}
echo fg_select_all_script();
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Firewall status')?></h2></div>
	<div class="panel-body">
<?php if ($st === null): ?>
		<p><?=gettext('The firewall state could not be read.')?></p>
<?php else: ?>
		<table class="table table-condensed">
			<tr><th><?=gettext('Aliases FLOWGUARD_BLOCKLIST / FLOWGUARD_BLOCKNETS')?></th><td><?=($st['alias_exists'] || $st['net_alias_exists']) ? fg_h(sprintf(gettext('present, %d entr(y/ies)'), count($st['config_addresses']))) : fg_h(gettext('not created yet (created with the first block)'))?></td>
			<th><?=gettext('Floating rules')?></th><td><?=fg_h(sprintf(gettext('%1$d of %2$d present'), $st['rules_found'], $st['rules_expected']))?><?=$st['rules_disabled'] ? ' ' . fg_h(gettext('(disabled!)')) : ''?></td>
			<th><?=gettext('Live packet-filter tables')?></th><td><?=$st['table'] === null ? fg_h(gettext('not available yet')) : fg_h(sprintf(gettext('%d entr(y/ies)'), count($st['table'])))?></td></tr>
		</table>
<?php foreach ($st['problems'] as $p): ?>
		<div class="alert alert-warning"><?=fg_h($p)?></div>
<?php endforeach; if (!$st['problems']): ?>
		<p class="text-success"><?=gettext('The firewall matches FlowGuard\'s record.')?></p>
<?php endif; ?>
<?php endif; ?>
		<p class="text-muted"><?=gettext('The block list is the host alias FLOWGUARD_BLOCKLIST (single addresses) and, once you block a network, the network alias FLOWGUARD_BLOCKNETS (Firewall > Aliases), each used by two floating block rules (Firewall > Rules > Floating). All are normal pfSense objects and appear in configuration backups. Blocking also ends existing connections.')?></p>
<?php if ($canBlock): ?>
		<form method="post" action="/packages/flowguard/blocked.php" class="form-inline">
			<button type="submit" name="action" value="resync" class="btn btn-sm btn-default"><i class="fa-solid fa-rotate icon-embed-btn"></i><?=gettext('Re-apply')?></button>
			<button type="submit" name="action" value="emergency" class="btn btn-sm btn-warning" onclick="return confirm('<?=gettext('Remove the FlowGuard block rules and empty the block list now? Every blocked address is released.')?>');"><i class="fa-solid fa-triangle-exclamation icon-embed-btn"></i><?=gettext('Emergency Disable')?></button>
			<span class="text-muted"><?=gettext('Emergency Disable removes the rules and empties both aliases; the history below is kept.')?></span>
		</form>
<?php endif; ?>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Blocked addresses and networks')?> (<?=fg_h(count($active))?>)</h2></div>
	<div class="panel-body">
<?php if ($canBlock): ?>
		<form method="post" action="/packages/flowguard/blocked.php">
			<p class="form-inline">
				<input type="text" name="ip" maxlength="64" class="form-control input-sm" placeholder="<?=gettext('IP address or network, e.g. 203.0.113.0/24')?>" title="<?=gettext('A single address, or a whole network in CIDR form (at least /16 for IPv4, /48 for IPv6; it must be entirely public space).')?>">
				<input type="text" name="reason" maxlength="200" class="form-control input-sm" placeholder="<?=gettext('Reason (optional)')?>">
				<?=fg_duration_select()?>
				<button type="submit" name="action" value="preview" class="btn btn-sm btn-default"><i class="fa-solid fa-eye icon-embed-btn"></i><?=gettext('Preview impact')?></button>
				<button type="submit" name="action" value="block" class="btn btn-sm btn-danger" onclick="return confirm('<?=gettext('Block this address or network on the firewall now?')?>');"><i class="fa-solid fa-ban icon-embed-btn"></i><?=gettext('Block')?></button>
			</p>
		</form>
		<form method="post" action="/packages/flowguard/blocked.php">
		<p><button type="submit" name="action" value="unblock" class="btn btn-sm btn-success"><i class="fa-solid fa-lock-open icon-embed-btn"></i><?=gettext('Unblock selected')?></button></p>
<?php endif; ?>
		<div class="table-responsive"><table class="table table-striped table-hover table-condensed">
			<thead><tr><th><input type="checkbox" onclick="fgToggleAll(this)" title="<?=gettext('Select all')?>"></th><th><?=gettext('Address / network')?></th><th><?=gettext('Country')?></th><th><?=gettext('Organisation')?></th><th><?=gettext('Reason')?></th><th><?=gettext('Blocked at')?></th><th><?=gettext('Expires')?></th><th><?=gettext('By')?></th><th><?=gettext('From')?></th></tr></thead>
			<tbody>
<?php foreach ($active as $ip => $r):
	$isNet = FlowGuardBlocklist::isNetwork($ip);
	list($cc, $org, ) = $isNet ? array('', gettext('(network)'), '') : fg_intel_text(isset($im[$ip]) ? $im[$ip] : null);
	$exp = $r['expires_at_ms'] === null ? null : (int)$r['expires_at_ms']; ?>
				<tr><td><input type="checkbox" name="ips[]" value="<?=fg_h($ip)?>"></td><td><?=$isNet ? fg_h($ip) : fg_link_dest($ip)?></td><td><?=fg_h($cc)?></td><td><?=fg_h($org)?></td><td><?=fg_h($r['reason'])?></td><td><?=fg_h(fg_time($r['blocked_at_ms']))?></td><td><?php if ($exp === null): ?><?=gettext('never')?><?php else: ?><?=fg_h(fg_time($exp))?><?php if ($exp <= $nowMs): ?> <span class="label label-warning"><?=gettext('due')?></span><?php endif; ?><?php endif; ?></td><td><?=fg_h($r['blocked_by'])?></td><td><?=fg_h($r['blocked_from'])?></td></tr>
<?php endforeach; if (!$active): ?>
				<tr><td colspan="9" class="text-center"><?=gettext('Nothing is blocked.')?></td></tr>
<?php endif; ?>
			</tbody></table></div>
<?php if ($canBlock): ?>
		</form>
<?php endif; ?>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Unblocked (history)')?></h2></div>
	<div class="panel-body">
		<div class="table-responsive"><table class="table table-striped table-condensed">
			<thead><tr><th><?=gettext('Address')?></th><th><?=gettext('Reason')?></th><th><?=gettext('Blocked at')?></th><th><?=gettext('By')?></th><th><?=gettext('Unblocked at')?></th><th><?=gettext('By')?></th><th><?=gettext('Why')?></th></tr></thead>
			<tbody>
<?php foreach ($history as $r): ?>
				<tr><td><?=FlowGuardBlocklist::isNetwork($r['ip']) ? fg_h($r['ip']) : fg_link_dest($r['ip'])?></td><td><?=fg_h($r['reason'])?></td><td><?=fg_h(fg_time($r['blocked_at_ms']))?></td><td><?=fg_h($r['blocked_by'])?></td><td><?=fg_h(fg_time($r['removed_at_ms']))?></td><td><?=fg_h($r['removed_by'])?></td><td><?=fg_h($r['removal_reason'])?></td></tr>
<?php endforeach; if (!$history): ?>
				<tr><td colspan="7" class="text-center"><?=gettext('Nothing has been unblocked yet.')?></td></tr>
<?php endif; ?>
			</tbody></table></div>
		<p class="text-muted"><?=gettext('Every block, unblock and Emergency Disable is also written to the Audit tab.')?></p>
	</div>
</div>
<?php
$store->close();
include('foot.inc');

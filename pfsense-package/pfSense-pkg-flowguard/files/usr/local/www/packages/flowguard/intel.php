<?php
/*
 * intel.php - Intelligence settings: GeoIP database, AbuseIPDB key, database download.
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Needs the privilege "WebCfg - Services: FlowGuard intelligence settings" (ADR-025).
 * Everything here is an explicit button press; nothing runs by itself.
 *
 *  - GeoIP: "Update GeoIP database" starts a background helper that downloads the free DB-IP
 *    "IP to Country Lite" file (download.db-ip.com only) and installs it atomically. Look-ups are
 *    local: no address leaves the firewall for GeoIP. The page shows the licence attribution.
 *  - AbuseIPDB: store / remove the free API key. The key goes to a root-only file, never to
 *    config.xml or the database, and is never shown again (only its last 4 characters).
 *  - Database: download a consistent copy of the FlowGuard database (VACUUM INTO). The copy holds every
 *    recorded conversation: treat it as sensitive. The download is written to the audit log.
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');
require_once('/usr/local/pkg/flowguard/jobs.inc');
require_once('/usr/local/pkg/flowguard/reputation.inc');

$nowMs = fg_now_ms();
$canAdmin = fg_can_admin();
$msg = '';
$msgClass = 'info';

/* ---- database snapshot: must run before any output ------------------------------------------------------ */
if ($canAdmin && isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'snapshot') {
	$store = fg_open_reader();
	$tmpFile = null;
	if ($store === null) {
		$msg = gettext('There is no FlowGuard database yet.');
		$msgClass = 'warning';
	} else {
		try {
			$need = (int)($store->sizeBytes() * 1.3) + 52428800;
			$free = (float)@disk_free_space(FLOWGUARD_DB_DIR);
			if ($free < $need) {
				throw new RuntimeException(sprintf(gettext('Not enough free disk space for a copy (needs about %s).'), fg_bytes($need)));
			}
			$tmpFile = FLOWGUARD_DB_DIR . '/snapshot-' . getmypid() . '-' . bin2hex(random_bytes(4)) . '.db';
			$store->raw()->exec("VACUUM INTO '" . SQLite3::escapeString($tmpFile) . "'");
			@chmod($tmpFile, 0600);
			$size = (int)filesize($tmpFile);
			if ($size < 4096) {
				throw new RuntimeException(gettext('The copy could not be made.'));
			}
			try {
				$w = FlowGuardStore::openShortWriter(FLOWGUARD_DB_FILE);
				if ($w !== null) {
					$a = flowguard_admin_actor();
					$w->auditAppend(array('event_id' => FlowGuardUuid::v5('snapshot|' . $nowMs . '|' . mt_rand()), 'occurred_at_ms' => $nowMs,
					    'actor' => $a['name'], 'actor_ip' => $a['ip'], 'action' => 'database_download', 'mode' => 'observe',
					    'reason' => 'Downloaded a copy of the FlowGuard database (' . $size . ' bytes)', 'firewall_result' => 'not_applicable'));
					$w->close();
				}
			} catch (Throwable $e) {
				/* the download proceeds; the audit failure is logged */
				log_error('FlowGuard: could not audit the database download: ' . $e->getMessage());
			}
			while (ob_get_level() > 0) {
				ob_end_clean();
			}
			header('Content-Type: application/vnd.sqlite3');
			header('Content-Disposition: attachment; filename="flowguard-' . gmdate('Ymd-His') . '.db"');
			header('Content-Length: ' . $size);
			header('Cache-Control: no-store');
			readfile($tmpFile);
			@unlink($tmpFile);
			$store->close();
			exit;
		} catch (Throwable $e) {
			if ($tmpFile !== null) {
				@unlink($tmpFile);
			}
			$msg = $e->getMessage();
			$msgClass = 'danger';
		}
		$store->close();
	}
}

/* ---- other actions --------------------------------------------------------------------------------------- */
$keyFile = FLOWGUARD_ABUSE_KEY_FILE;
if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && is_string($_POST['action'])) {
	if (!$canAdmin) {
		$msg = gettext('Your account may not change these settings.');
		$msgClass = 'danger';
	} elseif ($_POST['action'] === 'geo_update') {
		$err = flowguard_spawn_job('geoip');
		if ($err === null) {
			$msg = gettext('The GeoIP update was started in the background. This page refreshes while it runs (usually under a minute).');
			$msgClass = 'info';
		} else {
			$msg = $err;
			$msgClass = 'warning';
		}
	} elseif ($_POST['action'] === 'abuse_set') {
		$err = FlowGuardAbuse::storeKey($keyFile, isset($_POST['abuse_key']) ? $_POST['abuse_key'] : null);
		if ($err === null) {
			$msg = gettext('The AbuseIPDB key was stored (root-only file). It is not shown again.');
			$msgClass = 'success';
		} else {
			$msg = gettext('The key was not stored: ') . $err;
			$msgClass = 'danger';
		}
	} elseif ($_POST['action'] === 'abuse_remove') {
		if (FlowGuardAbuse::removeKey($keyFile)) {
			$msg = gettext('The AbuseIPDB key was deleted.');
			$msgClass = 'success';
		} else {
			$msg = gettext('The key file could not be deleted.');
			$msgClass = 'danger';
		}
	}
}

$pgtitle = array(gettext('Services'), gettext('FlowGuard'), gettext('Intelligence'));
include('head.inc');
fg_tabs('intel');
if ($msg !== '') {
	print_info_box(htmlspecialchars($msg), $msgClass, '');
}
if (!$canAdmin) {
	print_info_box(htmlspecialchars(gettext('Your account may not use this page. It needs the privilege "WebCfg - Services: FlowGuard intelligence settings".')), 'danger', '');
	include('foot.inc');
	exit;
}

$geo = flowguard_geo();
$geoMeta = $geo !== null ? $geo->meta() : array();
if ($geo !== null) {
	$geo->close();
}
$job = FlowGuardJobs::status('geoip');
$abuse = flowguard_abuse_client();
$ks = $abuse->keyState();
$store = fg_open_reader();
$used = $store !== null ? $store->usageToday('abuseipdb', $nowMs) : 0;
$dbBytes = $store !== null ? $store->sizeBytes() : 0;
if ($store !== null) {
	$store->close();
}
if ($job['state'] === 'running'):
?>
<script>setTimeout(function () { window.location.href = '/packages/flowguard/intel.php'; }, 4000);</script>
<?php endif; ?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('GeoIP country database (DB-IP Lite)')?></h2></div>
	<div class="panel-body">
		<table class="table table-condensed">
			<tr><th><?=gettext('Installed')?></th><td><?php if ($geo === null): ?><?=gettext('No. Press "Update GeoIP database" to download it.')?><?php else: ?><?=fg_h(sprintf(gettext('Yes: %1$s, %2$s IPv4 and %3$s IPv6 ranges, downloaded %4$s'),
			    isset($geoMeta['month']) ? $geoMeta['month'] : '?', isset($geoMeta['rows_v4']) ? fg_num((int)$geoMeta['rows_v4']) : '?',
			    isset($geoMeta['rows_v6']) ? fg_num((int)$geoMeta['rows_v6']) : '?', isset($geoMeta['fetched_at']) ? fg_time((int)$geoMeta['fetched_at'] * 1000) : '?'))?><?php endif; ?></td></tr>
			<tr><th><?=gettext('Last update')?></th><td><?php if ($job['state'] === 'idle'): ?><?=gettext('Never run from this page.')?><?php else: ?><span class="label label-<?=$job['state'] === 'ok' ? 'success' : ($job['state'] === 'running' ? 'info' : 'danger')?>"><?=fg_h($job['state'])?></span> <?=fg_h($job['message'])?><?php if ($job['started'] !== null): ?> (<?=fg_h(fg_time($job['started'] * 1000))?>)<?php endif; ?><?php endif; ?></td></tr>
		</table>
		<form method="post" action="/packages/flowguard/intel.php">
			<button type="submit" name="action" value="geo_update" class="btn btn-sm btn-primary"<?=$job['state'] === 'running' ? ' disabled' : ''?>><i class="fa-solid fa-download icon-embed-btn"></i><?=gettext('Update GeoIP database')?></button>
		</form>
		<p class="text-muted"><?=gettext('Downloads one file (about 5 MB) from download.db-ip.com over HTTPS when you press the button. FlowGuard never downloads it by itself; a new file is published monthly. Look-ups are done locally, so no address leaves the firewall for GeoIP.')?></p>
<?php echo fg_attribution_html(); ?>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('AbuseIPDB reputation (optional)')?></h2></div>
	<div class="panel-body">
		<table class="table table-condensed">
			<tr><th><?=gettext('API key')?></th><td><?php if ($ks['present']): ?><?=fg_h(sprintf(gettext('stored (ends in ...%s)'), $ks['last4']))?><?php elseif ($ks['problem'] !== null): ?><span class="text-danger"><?=fg_h($ks['problem'])?></span><?php else: ?><?=gettext('none')?><?php endif; ?></td></tr>
			<tr><th><?=gettext('Checks today (UTC)')?></th><td><?=fg_h(sprintf(gettext('%1$d of %2$d allowed by FlowGuard (the free AbuseIPDB plan allows 1000)'), $used, FlowGuardAbuse::DAILY_SOFT_LIMIT))?></td></tr>
		</table>
		<form method="post" action="/packages/flowguard/intel.php" class="form-inline" autocomplete="off">
			<input type="password" name="abuse_key" maxlength="128" autocomplete="off" class="form-control input-sm" placeholder="<?=gettext('Paste your AbuseIPDB API key')?>">
			<button type="submit" name="action" value="abuse_set" class="btn btn-sm btn-primary"><i class="fa-solid fa-key icon-embed-btn"></i><?=gettext('Save key')?></button>
<?php if ($ks['present'] || $ks['problem'] !== null): ?>
			<button type="submit" name="action" value="abuse_remove" class="btn btn-sm btn-danger" onclick="return confirm('<?=gettext('Delete the stored AbuseIPDB key?')?>');"><i class="fa-solid fa-trash icon-embed-btn"></i><?=gettext('Delete key')?></button>
<?php endif; ?>
		</form>
		<p class="text-muted"><?=gettext('Get a free key from your AbuseIPDB account (abuseipdb.com). It is kept in a file only root can read and is never written to config.xml, the database, logs or backups made by FlowGuard. Reputation is looked up only when you press "Check reputation" on the Destinations tab, only for public addresses you select, and the answer is cached for 24 hours. The score is the community-reported abuse confidence: a signal for you to weigh, never an automatic block. Delete the key here before uninstalling the package.')?></p>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Database')?></h2></div>
	<div class="panel-body">
		<p><?=gettext('Current size')?>: <?=fg_h(fg_bytes($dbBytes))?> (<?=fg_h(FLOWGUARD_DB_FILE)?>)</p>
		<form method="post" action="/packages/flowguard/intel.php">
			<button type="submit" name="action" value="snapshot" class="btn btn-sm btn-default"><i class="fa-solid fa-file-arrow-down icon-embed-btn"></i><?=gettext('Download a copy of the database')?></button>
		</form>
		<p class="text-muted"><?=gettext('Makes a consistent copy (SQLite VACUUM INTO) and downloads it. It contains every recorded conversation between your devices and the Internet: store it securely. Each download is written to the Audit tab. For a full backup of the firewall, use Diagnostics > Backup & Restore as usual.')?></p>
	</div>
</div>
<?php
include('foot.inc');

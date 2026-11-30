<?php
/*
 * flowguardd.php
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * FlowGuard collector daemon (ADR-023). Receives NetFlow v9 / IPFIX from
 * softflowd on 127.0.0.1 only, runs the engine and stores conversations in
 * SQLite. Started and supervised by /usr/local/etc/rc.d/flowguard.sh through
 * daemon(8); it runs at low priority and with a 128 MB memory limit.
 *
 *   php flowguardd.php [--config=/usr/local/etc/flowguard/runtime.json]
 *
 * It never touches the pfSense configuration or the packet filter itself.
 * The only things it writes are the SQLite database under /var/db/flowguard
 * and log lines. Two separate helpers may be started, each with a fixed
 * argument list and no shell: flowguard_job.php expire (lift a temporary
 * block) and flowguard_job.php telegram (report an inbound alert and apply
 * a block only after /yes).
 *
 * Signals: TERM/INT stop cleanly (flush everything), HUP reload the runtime
 * configuration. Without the pcntl extension signals are not handled
 * gracefully (the last few seconds of pairing buffer would be lost on stop).
 */

if (PHP_SAPI !== 'cli') {
	exit(1);
}
ini_set('memory_limit', '128M');
ini_set('display_errors', 'stderr');
set_time_limit(0);
umask(0077);

require_once('/usr/local/pkg/flowguard/settings.inc');
require_once('/usr/local/pkg/flowguard/daemon.inc');

function fgd_log($msg) {
	fwrite(STDERR, '[' . date('c') . '] flowguardd: ' . $msg . "\n");
}

function fgd_load_config($path) {
	$raw = @file_get_contents($path);
	if ($raw === false) {
		return null;
	}
	$cfg = json_decode($raw, true);
	return flowguard_runtime_config_valid($cfg) ? $cfg : null;
}

$configPath = FLOWGUARD_RUNTIME_FILE;
foreach (array_slice($argv, 1) as $a) {
	if (strpos($a, '--config=') === 0) {
		$configPath = substr($a, 9);
	}
}

$cfg = fgd_load_config($configPath);
if ($cfg === null) {
	fgd_log("cannot load a valid runtime configuration from $configPath; exiting");
	exit(2);
}

$stop = false;
$reload = false;
if (function_exists('pcntl_async_signals')) {
	pcntl_async_signals(true);
	pcntl_signal(SIGTERM, function () use (&$stop) {
		$stop = true;
	});
	pcntl_signal(SIGINT, function () use (&$stop) {
		$stop = true;
	});
	pcntl_signal(SIGHUP, function () use (&$reload) {
		$reload = true;
	});
} else {
	fgd_log('pcntl extension not available: no graceful shutdown or reload');
}

function fgd_bind($cfg) {
	$s = @stream_socket_server('udp://' . FLOWGUARD_LISTEN_HOST . ':' . $cfg['listen_port'], $errno, $errstr, STREAM_SERVER_BIND);
	if (!$s) {
		fgd_log("cannot bind udp://" . FLOWGUARD_LISTEN_HOST . ":{$cfg['listen_port']}: $errstr");
		return null;
	}
	stream_set_blocking($s, false);
	return $s;
}

try {
	$store = FlowGuardStore::openWriter($cfg['db_file']);
} catch (Throwable $e) {
	fgd_log('cannot open the database: ' . $e->getMessage());
	exit(3);
}
/* Single instance. PHP binds UDP sockets with SO_REUSEADDR, so two daemons could otherwise share
 * the port and silently split the datagrams (found by tests/php/live_daemon_test.php). The lock is
 * released by the kernel when the process exits, however it exits. */
$lockFh = @fopen(dirname($cfg['db_file']) . '/flowguardd.lock', 'c');
if ($lockFh === false || !flock($lockFh, LOCK_EX | LOCK_NB)) {
	fgd_log('another flowguardd instance already holds the lock; exiting');
	exit(4);
}
$sock = fgd_bind($cfg);
if ($sock === null) {
	exit(4);
}
/**
 * Temporary blocks: start the expiry helper (a separate PHP process that loads pfSense's own
 * libraries and unblocks through blocklist.inc). The daemon never changes the firewall itself.
 * No shell is involved: proc_open() with an argument array, fixed strings only.
 */
function fgd_expiry_hook($expired) {
	static $proc = null;
	static $started = 0.0;
	if (is_resource($proc)) {
		$st = proc_get_status($proc);
		if ($st['running']) {
			return;
		}
		if ($st['exitcode'] > 0) {
			fgd_log('expiry helper exited with status ' . $st['exitcode']);
		}
		proc_close($proc);
		$proc = null;
	}
	if ($expired < 1 || microtime(true) - $started < 60.0 || !is_file(FLOWGUARD_JOB_SCRIPT)) {
		return;
	}
	$started = microtime(true);
	$spec = array(0 => array('file', '/dev/null', 'r'), 1 => array('file', '/dev/null', 'w'), 2 => STDERR);
	$p = @proc_open(array(FLOWGUARD_PHP_CLI, '-f', FLOWGUARD_JOB_SCRIPT, '--', 'expire'), $spec, $pipes);
	if (is_resource($p)) {
		$proc = $p;
		fgd_log($expired . ' temporary block(s) expired: started the expiry helper');
	} else {
		fgd_log('cannot start the expiry helper');
	}
}

/**
 * Telegram: start the helper when at least one chat id is configured. The helper
 * reads the token file itself. This process does not see the token. No shell.
 */
function fgd_telegram_hook($enabled) {
	static $proc = null;
	static $started = 0.0;
	if (is_resource($proc)) {
		$st = proc_get_status($proc);
		if ($st['running']) {
			return;
		}
		if ($st['exitcode'] > 0) {
			fgd_log('telegram helper exited with status ' . $st['exitcode']);
		}
		proc_close($proc);
		$proc = null;
	}
	if (!$enabled || microtime(true) - $started < 30.0 || !is_file(FLOWGUARD_JOB_SCRIPT)) {
		return;
	}
	$started = microtime(true);
	$spec = array(0 => array('file', '/dev/null', 'r'), 1 => array('file', '/dev/null', 'w'), 2 => STDERR);
	$p = @proc_open(array(FLOWGUARD_PHP_CLI, '-f', FLOWGUARD_JOB_SCRIPT, '--', 'telegram'), $spec, $pipes);
	if (is_resource($p)) {
		$proc = $p;
	} else {
		fgd_log('cannot start the telegram helper');
	}
}

$daemon = new FlowGuardDaemon($cfg, $store, microtime(true));
$daemon->setExpiryHook('fgd_expiry_hook');
fgd_log('started; listening on ' . FLOWGUARD_LISTEN_HOST . ':' . $cfg['listen_port'] .
    '; interfaces mapped: ' . count($cfg['views']));

$lastTick = 0.0;
while (!$stop) {
	$r = array($sock);
	$w = $e = null;
	$n = @stream_select($r, $w, $e, 0, 250000);
	if ($n) {
		for ($i = 0; $i < 500; $i++) {
			$data = @stream_socket_recvfrom($sock, 65535, 0, $peer);
			if ($data === false || $data === '') {
				break;
			}
			$pos = strrpos((string)$peer, ':');
			$host = ($pos === false) ? (string)$peer : substr($peer, 0, $pos);
			$daemon->ingest($data, $host, microtime(true));
		}
	}
	$now = microtime(true);
	if ($now - $lastTick >= 1.0) {
		$lastTick = $now;
		$daemon->tick($now);
		fgd_telegram_hook(!empty($cfg['telegram_chat_ids']));
		if (memory_get_usage(true) > 100 * 1048576) {
			gc_collect_cycles();
			if (memory_get_usage(true) > 100 * 1048576) {
				fgd_log('memory above 100 MB: flushing the pairing buffer');
				$daemon->tick($now, true);
			}
		}
	}
	if ($reload) {
		$reload = false;
		$new = fgd_load_config($configPath);
		if ($new === null) {
			fgd_log('reload refused: invalid runtime configuration (keeping the old one)');
			continue;
		}
		$daemon->shutdown(microtime(true));
		if ($new['listen_port'] !== $cfg['listen_port']) {
			fclose($sock);
			$sock = fgd_bind($new);
			if ($sock === null) {
				exit(4);
			}
		}
		$cfg = $new;
		$daemon = new FlowGuardDaemon($cfg, $store, microtime(true));
		$daemon->setExpiryHook('fgd_expiry_hook');
		fgd_log('configuration reloaded; interfaces mapped: ' . count($cfg['views']));
	}
}

fgd_log('stopping');
$daemon->shutdown(microtime(true));
$store->close();
exit(0);

<?php
/*
 * Phase 11: Telegram reports and confirmed blocks (telegram.inc, ADR-027).
 * Canned Bot API replies. No network. A real pfSense is staging T26.
 */
require_once __DIR__ . '/lib.php';
set_include_path(__DIR__ . '/stubs' . PATH_SEPARATOR . get_include_path());
require_once 'pfsense_fake.php';
define('FLOWGUARD_PFCTL', '/bin/echo');
define('FLOWGUARD_FIREWALL_LOCK', sys_get_temp_dir() . '/fg-tg-' . getmypid() . '.lock');
$tokFile = sys_get_temp_dir() . '/fg-tg-' . getmypid() . '.token';
define('FLOWGUARD_TELEGRAM_TOKEN_FILE', $tokFile);
require_once '/usr/local/pkg/flowguard.inc';
require_once '/usr/local/pkg/flowguard/blocklist.inc';
require_once '/usr/local/pkg/flowguard/telegram.inc';
require_once __DIR__ . '/stubs/pf_sim.php';

$secret = '123456789:' . str_repeat('A', 32);
$nowMs = 1700000000000;

function tg_store() {
	static $n = 0;
	$f = sys_get_temp_dir() . '/fgtg_' . getmypid() . '_' . (++$n) . '/flowguard.db';
	return FlowGuardStore::openWriter($f);
}
function tg_msg($id, $chat, $text, $type = 'private', $user = 7) {
	return array('update_id' => $id, 'message' => array(
		'message_id' => $id, 'text' => $text,
		'chat' => array('id' => $chat, 'type' => $type),
		'from' => array('id' => $user),
	));
}
function tg_client($store, array &$script, array &$sent, $file) {
	$http = function ($method, array $payload) use (&$script, &$sent) {
		if ($method === 'sendMessage') {
			$sent[] = $payload['text'];
			return array(200, array('ok' => true));
		}
		if ($method === 'getUpdates') {
			$off = isset($payload['offset']) ? (int)$payload['offset'] : 0;
			$batch = $script ? array_shift($script) : array();
			$batch = array_values(array_filter($batch, function ($u) use ($off) {
				return is_array($u) && isset($u['update_id']) && $u['update_id'] >= $off;
			}));
			return array(200, array('ok' => true, 'result' => $batch));
		}
		return null;
	};
	$resolve = function ($host) {
		return $host === 'api.telegram.org' ? array('1.1.1.1') : array('127.0.0.1');
	};
	return new FlowGuardTelegram($http, $resolve, $file);
}
function tg_code($sent) {
	$last = $sent[count($sent) - 1];
	t_ok(preg_match('/\/yes ([A-Z2-9]{8})/', $last, $m) === 1, 'confirmation code offered');
	return $m[1];
}
function tg_dump($store, array $sent) {
	$row = $store->one("SELECT metrics_json, detail FROM system_health WHERE component = 'telegram'");
	$audit = json_encode($store->auditRows(50));
	return ($row ? $row['metrics_json'] . $row['detail'] : '') . $audit . implode("\n", $sent);
}

/* ---- token file -------------------------------------------------------------------------------- */
t_eq(FlowGuardTelegram::tokenProblem('short'), 'the bot token must be the value BotFather shows (digits, a colon, then 30 to 64 letters, digits, "_" or "-")', 'a short token is refused');
t_eq(FlowGuardTelegram::storeToken($tokFile, 'bad'), FlowGuardTelegram::tokenProblem('bad'), 'a bad token is not stored');
t_ok(!file_exists($tokFile), 'no file after a refused token');
t_eq(FlowGuardTelegram::storeToken($tokFile, '  ' . $secret . "\n"), null, 'a valid token is stored');
t_eq(decoct(fileperms($tokFile) & 0777), '600', 'token file is mode 0600');
$post = array('telegram_bot_token' => $secret, 'telegram_remove_token' => '', 'listen_port' => '2055');
t_eq(flowguard_consume_telegram_token($post, $tokFile), array(), 'consume accepts the token');
t_eq($post['telegram_bot_token'], '', 'consume blanks the token so it cannot be saved in config');
t_ok(strpos(json_encode($post), $secret) === false, 'the blanked settings contain no token');
$errs = flowguard_validate_settings(array('telegram_bot_token' => $secret));
t_ok(count($errs) >= 1 && strpos(implode(' ', $errs), $secret) === false, 'a token left in settings is rejected without echoing it');
t_eq(FlowGuardTelegram::idList('42, 42 99', 5), array('42', '99'), 'chat ids are parsed and de-duplicated');
t_eq(FlowGuardTelegram::idList('-100', 5), null, 'a group id is not a valid chat id');
t_eq(FlowGuardTelegram::idList('1 2 3 4 5 6', 5), null, 'more than five chats is refused');
@unlink($tokFile);
symlink('/etc/passwd', $tokFile);
t_eq(FlowGuardTelegram::storeToken($tokFile, $secret), 'the token file is not a regular file', 'a symlink is not replaced');
@unlink($tokFile);
FlowGuardTelegram::storeToken($tokFile, $secret);

/* ---- commands that must not block -------------------------------------------------------------- */
$store = tg_store();
$script = array();
$sent = array();
$calls = array();
$blocker = function ($actor, $action, $ip, $expires, $nowMs) use (&$calls) {
	$calls[] = array($action, $ip, $expires, $actor['name']);
	return array('applied' => array($ip), 'rejected' => array(), 'error' => null, 'saved' => true, 'verified' => true);
};
$tg = tg_client($store, $script, $sent, $tokFile);
$script = array(array(tg_msg(1, 42, '/block 1.1.1.1')));
$r = $tg->run($store, array('42'), array(), $nowMs, $blocker);
t_eq($calls, array(), 'a /block without /yes does not call the blocker');
t_eq($r['blocked'], 0, 'nothing was blocked');
t_ok(strpos($sent[0], 'Nothing is blocked yet.') !== false, 'the reply says nothing is blocked yet');
t_ok(strpos($sent[0], '1.1.1.1') !== false, 'the reply names the public address');
$code = tg_code($sent);

$script = array(array(tg_msg(1, 42, '/block 1.1.1.1')));
$r = $tg->run($store, array('42'), array(), $nowMs, $blocker);
t_eq($calls, array(), 'replaying the same update does nothing');
t_eq($r['updates'], 0, 'the stored offset skips the old update');

$script = array(array(tg_msg(2, 99, '/block 1.1.1.1')));
$tg->run($store, array('42'), array(), $nowMs, $blocker);
t_eq($calls, array(), 'a chat that is not allowlisted cannot block');
$audit = $store->auditRows(10);
t_eq($audit[0]['action'], 'telegram_reject', 'the refusal is audited');
t_eq($audit[0]['actor'], 'telegram:99', 'the audit names the chat');
t_eq($audit[0]['firewall_result'], 'not_applicable', 'a refusal does not claim a firewall change');

$script = array(array(tg_msg(3, 42, '/block 1.1.1.1', 'group')));
$tg->run($store, array('42'), array(), $nowMs, $blocker);
t_eq($calls, array(), 'a group chat is refused');

$script = array(array(tg_msg(4, 42, '/block 1.1.1.1', 'private', 8)));
$tg->run($store, array('42'), array('7'), $nowMs, $blocker);
t_eq($calls, array(), 'a user who is not allowlisted cannot block');
t_ok(strpos($sent[count($sent) - 1], 'not allowed') !== false, 'the user is told');

$script = array(array(tg_msg(5, 42, '/block 10.1.1.1', 'private', 7)));
$tg->run($store, array('42'), array('7'), $nowMs, $blocker);
t_eq($calls, array(), 'a private address is refused before the blocker');
t_ok(strpos($sent[count($sent) - 1], 'Nothing was changed.') !== false, 'the private-address reply changes nothing');

$script = array(array(tg_msg(6, 42, '/block 1.2.3.0/24', 'private', 7)));
$tg->run($store, array('42'), array('7'), $nowMs, $blocker);
t_eq($calls, array(), 'a network is refused');
t_ok(strpos($sent[count($sent) - 1], 'Network blocks') !== false, 'the reply says networks are refused');

$script = array(array(tg_msg(7, 42, '/emergency', 'private', 7)));
$tg->run($store, array('42'), array('7'), $nowMs, $blocker);
t_eq($calls, array(), 'Emergency Disable is not available from Telegram');
t_ok(strpos($sent[count($sent) - 1], 'Blocked') !== false, 'the reply points at the Blocked page');

$script = array(array(tg_msg(8, 42, '/yes NOTACODE', 'private', 7)));
$tg->run($store, array('42'), array('7'), $nowMs, $blocker);
t_eq($calls, array(), 'a wrong confirmation code does not block');

/* the earlier /block for 1.1.1.1 (update 1) was superseded by later /block attempts that were refused
 * before storing a code, except the first one. Issue a fresh /block and confirm it. */
$script = array(array(tg_msg(9, 42, '/block 1.1.1.1', 'private', 7)));
$tg->run($store, array('42'), array('7'), $nowMs, $blocker);
$code = tg_code($sent);
$script = array(array(tg_msg(10, 42, '/yes ' . $code, 'private', 7)));
$r = $tg->run($store, array('42'), array('7'), $nowMs, $blocker);
t_eq(count($calls), 1, 'one /yes applies one block');
t_eq($calls[0][0], 'block', 'the action is a block');
t_eq($calls[0][1], '1.1.1.1', 'the address comes from the confirmed command');
t_eq($calls[0][3], 'telegram:42', 'the actor is the chat');
t_eq($calls[0][2], $nowMs + FlowGuardTelegram::BLOCK_MS, 'the default block lasts 24 hours');
t_ok(strpos($sent[count($sent) - 1], 'Confirmed in the packet filter.') !== false, 'success is claimed only when the blocker verified it');

$script = array(array(tg_msg(11, 42, '/yes ' . $code, 'private', 7)));
$tg->run($store, array('42'), array('7'), $nowMs, $blocker);
t_eq(count($calls), 1, 'the confirmation code is single-use');

$script = array(array(tg_msg(12, 42, '/block 1.0.0.1 permanent', 'private', 7)));
$tg->run($store, array('42'), array('7'), $nowMs, $blocker);
$code = tg_code($sent);
$script = array(array(tg_msg(13, 42, '/yes ' . $code, 'private', 7)));
$tg->run($store, array('42'), array('7'), $nowMs, $blocker);
t_eq($calls[1][2], null, 'the word permanent is a block with no expiry');

t_ok(strpos(tg_dump($store, $sent), $secret) === false, 'the token is absent from replies, health and the audit log');

/* ---- real block manager: protected address refused, public address blocked ------------------- */
$GLOBALS['FAKE']['config'] = array('aliases' => array('alias' => array()), 'filter' => array('rule' => array()));
$pf = new Pf();
$pf->protected = array('8.8.8.8' => 'DNS server');
$fw = tg_store();
$bl = new FlowGuardBlocklist($pf->env());
$real = function ($actor, $action, $ip, $expires, $nowMs) use ($bl, $fw) {
	if ($action === 'unblock') {
		return $bl->unblock($fw, array($ip), $actor, $nowMs, 'Unblocked from Telegram');
	}
	return $bl->block($fw, array($ip), 'Blocked from Telegram', $actor, $nowMs, $expires);
};
$script = array();
$sent = array();
$tg = tg_client($fw, $script, $sent, $tokFile);
$script = array(array(tg_msg(1, 42, '/block 8.8.8.8')));
$tg->run($fw, array('42'), array(), $nowMs, $real);
$code = tg_code($sent);
$script = array(array(tg_msg(2, 42, '/yes ' . $code)));
$tg->run($fw, array('42'), array(), $nowMs, $real);
t_eq($fw->activeBlocks(), array(), 'a protected address is not blocked');
t_eq($pf->table, null, 'the packet filter table was not created for a refusal');
t_ok(strpos($sent[count($sent) - 1], 'protected') !== false, 'the chat is told why');

$script = array(array(tg_msg(3, 42, '/block 1.1.1.1')));
$tg->run($fw, array('42'), array(), $nowMs, $real);
t_eq($fw->activeBlocks(), array(), 'still nothing blocked before /yes');
$code = tg_code($sent);
$script = array(array(tg_msg(4, 42, '/yes ' . $code)));
$tg->run($fw, array('42'), array(), $nowMs, $real);
t_eq(array_keys($fw->activeBlocks()), array('1.1.1.1'), 'the confirmed address is blocked');
t_eq($fw->activeBlocks()['1.1.1.1']['blocked_by'], 'telegram:42', 'the block record names the chat');
t_ok(in_array('1.1.1.1', $pf->table, true), 'the address is in the simulated pf table');
$saw = false;
foreach ($fw->auditRows(10) as $aud) {
	if ($aud['action'] === 'block' && $aud['destination_ip'] === '1.1.1.1' && $aud['firewall_result'] === 'success'
	    && $aud['actor'] === 'telegram:42' && (int)$aud['expires_at_ms'] === $nowMs + FlowGuardTelegram::BLOCK_MS) {
		$saw = true;
	}
}
t_ok($saw, 'the audit records the chat, success, and the 24 hour expiry');

$script = array(array(tg_msg(5, 42, '/unblock 1.1.1.1')));
$tg->run($fw, array('42'), array(), $nowMs, $real);
$code = tg_code($sent);
$script = array(array(tg_msg(6, 42, '/yes ' . $code)));
$tg->run($fw, array('42'), array(), $nowMs, $real);
t_eq($fw->activeBlocks(), array(), 'an unblock from Telegram removes the address');
t_ok(strpos(tg_dump($fw, $sent), $secret) === false, 'the token is still absent after a real block');

/* ---- reporting an inbound alert ---------------------------------------------------------------- */
$store = tg_store();
$store->addAlert(array(
	'alert_id' => FlowGuardUuid::v5('inbound-report'), 'created_at_ms' => $nowMs,
	'rule_name' => 'inbound_burst', 'severity' => 'high', 'source_ip' => '9.9.9.9',
	'observed_behavior' => 'laptop-renamed.lan was mentioned here and must not be sent',
	'baseline' => array(),
	'evidence' => array('hour_ts' => 1, 'bytes_received' => 100 * 1048576, 'lan_hosts' => 2, 'ports' => 1, 'top_ports' => array(443)),
	'recommended_steps' => 'Nothing was blocked.',
));
$store->addAlert(array(
	'alert_id' => FlowGuardUuid::v5('lan-spike'), 'created_at_ms' => $nowMs,
	'rule_name' => 'volume_spike', 'severity' => 'high', 'source_ip' => '192.168.1.9',
	'observed_behavior' => 'a LAN host', 'baseline' => array(), 'evidence' => array(),
	'recommended_steps' => 'Nothing was blocked.',
));
$script = array(array());
$sent = array();
$tg = tg_client($store, $script, $sent, $tokFile);
$r = $tg->run($store, array('42'), array(), $nowMs, $blocker);
t_eq($r['reported'], 1, 'one inbound alert is reported');
t_ok(strpos($sent[0], '9.9.9.9') !== false, 'the report names the public address');
t_ok(strpos($sent[0], 'Nothing was blocked.') !== false, 'the report says nothing was blocked');
t_ok(strpos($sent[0], '443') !== false, 'the report includes the top port');
t_ok(strpos($sent[0], 'laptop-renamed') === false, 'a LAN hostname is not included');
t_ok(strpos($sent[0], '192.168.1.9') === false, 'a LAN-host alert is not sent to Telegram');
t_ok(strpos($sent[0], '/block ') !== false, 'the report offers /block with the alert id');
$script = array(array());
$r = $tg->run($store, array('42'), array(), $nowMs, $blocker);
t_eq($r['reported'], 0, 'the same alert is not reported twice');

/* block by alert id */
if (preg_match('/\/block ([0-9a-f-]{36})/', $sent[0], $m)) {
	$script = array(array(tg_msg(20, 42, '/block ' . $m[1])));
	$before = count($calls);
	$tg->run($store, array('42'), array(), $nowMs, $blocker);
	t_eq(count($calls), $before, 'blocking by alert id still waits for /yes');
	t_ok(strpos($sent[count($sent) - 1], '9.9.9.9') !== false, 'the address is taken from the stored alert');
}
$spike = $store->one("SELECT alert_id FROM security_alerts WHERE rule_name = 'volume_spike'");
$script = array(array(tg_msg(21, 42, '/block ' . $spike['alert_id'])));
$before = count($calls);
$tg->run($store, array('42'), array(), $nowMs, $blocker);
t_eq(count($calls), $before, 'a LAN-host alert cannot be blocked from Telegram');

/* ---- test message: proves the token, the chat and the outbound path, and blocks nothing ---- */
$script = array(array(tg_msg(40, 42, '/test')));
$sent = array();
$testCalls = array();
$tg = tg_client($store, $script, $sent, $tokFile);
$tg->run($store, array('42'), array(), $nowMs, function () use (&$testCalls) {
	$testCalls[] = 1;
	return array('applied' => array(), 'rejected' => array(), 'error' => null, 'saved' => false, 'verified' => false);
});
t_eq($testCalls, array(), '/test does not block');
t_eq($sent[0], FlowGuardTelegram::TEST_TEXT, '/test replies that Telegram is connected');
t_ok(strpos($sent[0], 'Nothing was blocked.') !== false, 'the test reply says nothing was blocked');

$sent = array();
$script = array();
$tg = tg_client(tg_store(), $script, $sent, $tokFile);
$res = $tg->sendTest(array('42', '42', '99'));
t_eq(array($res['ok'], $res['sent']), array(true, 2), 'one test message is sent to each chat');
t_eq($sent[0], FlowGuardTelegram::TEST_TEXT, 'the settings test uses the same fixed text');
t_eq($sent[1], FlowGuardTelegram::TEST_TEXT, 'the second chat gets the same text');
t_ok(strpos($res['detail'] . implode("\n", $sent), $secret) === false, 'the test result does not contain the token');
$down = new FlowGuardTelegram(function () {
	return array(500, array('ok' => false));
}, function () {
	return array('1.1.1.1');
}, $tokFile);
$res = $down->sendTest(array('42'));
t_eq($res['ok'], false, 'a refused Telegram answer is not reported as success');
t_eq($res['sent'], 0, 'a failed test sends nothing that counts');

$resultFile = sys_get_temp_dir() . '/fg-tg-result-' . getmypid() . '.json';
$asked = array();
$got = flowguard_send_saved_telegram_test(array('telegram_chat_ids' => '42, 99'), function (array $ids) use (&$asked) {
	$asked = $ids;
	return array('ok' => true, 'sent' => count($ids), 'detail' => 'test message delivered to ' . count($ids) . ' chat(s)');
}, $resultFile);
t_eq($asked, array('42', '99'), 'the test button uses the chat ids already saved');
t_eq($got['ok'], true, 'the button is told the test was delivered');
$saved = flowguard_read_telegram_test_result($resultFile);
t_eq($saved['detail'], 'test message delivered to 2 chat(s)', 'the settings page can show the result');
t_eq(decoct(fileperms($resultFile) & 0777), '600', 'the test result file is mode 0600');
flowguard_write_telegram_test_result($resultFile, array('ok' => false, 'sent' => 0, 'detail' => 'leaked ' . $secret));
t_ok(strpos(flowguard_read_telegram_test_result($resultFile)['detail'], $secret) === false, 'a token cannot be shown in the test result');
$called = false;
$got = flowguard_send_saved_telegram_test(array('telegram_chat_ids' => ''), function () use (&$called) {
	$called = true;
	return array('ok' => true, 'sent' => 1, 'detail' => 'should not send');
}, $resultFile);
t_ok(!$called && $got['detail'] === 'Save a private chat id before sending a test', 'a test without a saved chat id is refused');
$got = flowguard_send_saved_telegram_test(array('telegram_chat_ids' => '42'), function () {
	throw new RuntimeException('telegram down');
}, $resultFile);
t_eq($got['detail'], 'test message could not be delivered', 'a failed test is reported and does not escape');
$_POST['telegram_send_test'] = 'Send test message';
$ie = array();
flowguard_validate_form(array('listen_port' => '2055', 'telegram_send_test' => 'Send test message', 'telegram_chat_ids' => '42'), $ie);
t_eq($_POST['telegram_send_test'], '', 'Save does not store the test button');
t_eq($ie, array(), 'the test button is not a settings error');
@unlink($resultFile);

/* no token: no HTTP */
@unlink($tokFile);
$called = false;
$http = function () use (&$called) { $called = true; return null; };
$bare = new FlowGuardTelegram($http, function () { return array('1.1.1.1'); }, $tokFile);
$bare->run(tg_store(), array('42'), array(), $nowMs, $blocker);
t_ok(!$called, 'without a token file nothing is sent');
t_eq($bare->sendTest(array('42'))['detail'], 'no bot token stored', 'a test message is not sent without a token');

t_eq(FlowGuardTelegram::phpCall('deleteWebhook', array(), $secret), null, 'only getUpdates and sendMessage are ever called');

t_finish('telegram');

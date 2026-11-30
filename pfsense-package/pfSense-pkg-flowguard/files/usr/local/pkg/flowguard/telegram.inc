<?php
/*
 * telegram.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Opt-in Telegram reports for the inbound anomaly rules, and a confirmed
 * block or unblock of one public address (Phase 11, ADR-027).
 *
 *   - Off until a bot token file exists AND at least one chat id is configured.
 *   - The token is a 0600 file. It is never written to config.xml, the database,
 *     the audit log, a health row, or a message this class returns.
 *   - Outbound HTTPS to api.telegram.org only, through the URL guard. The token
 *     is added to the request only inside phpCall(), which returns no URL.
 *   - /test and /start reply with one fixed sentence and change nothing.
 *   - /block and /unblock do not change the firewall. /yes with the single-use
 *     code does, by calling the blocker the caller supplies (blocklist.inc on
 *     the firewall). This file does not load the packet filter itself.
 *   - Networks and Emergency Disable are refused here.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');
require_once('/usr/local/pkg/flowguard/netguard.inc');
require_once('/usr/local/pkg/flowguard/engine.inc');
require_once('/usr/local/pkg/flowguard/detection.inc');

final class FlowGuardTelegram {
	const HOST = 'api.telegram.org';
	const CONFIRM_MS = 300000;          /* 5 minutes */
	const BLOCK_MS = 86400000;          /* 24 hours */
	const MAX_CHATS = 5;
	const MAX_USERS = 10;
	const MAX_SENT = 80;
	const TEST_TEXT = 'FlowGuard test: Telegram is connected. This chat can receive alerts. Nothing was blocked.';

	private $http;
	private $guard;
	private $tokenFile;

	/**
	 * $http($method, $payload) -> array(status, decoded JSON) or null.
	 * The method is "getUpdates" or "sendMessage". The token is not an argument:
	 * the production adapter (phpCall) adds it, and tests never receive it.
	 * $resolve($host) -> list of address strings, for the URL guard.
	 */
	public function __construct($http, $resolve, $tokenFile) {
		$this->http = $http;
		$this->guard = new FlowGuardUrlGuard($resolve, array(self::HOST));
		$this->tokenFile = $tokenFile;
	}

	/* ------------------------------------------------------------- token file */

	/** Why a token is not acceptable, or null. Telegram bot tokens are "<digits>:<secret>". */
	public static function tokenProblem($token) {
		if (!is_string($token) || !preg_match('/\A[0-9]{6,16}:[A-Za-z0-9_-]{30,64}\z/', $token)) {
			return 'the bot token must be the value BotFather shows (digits, a colon, then 30 to 64 letters, digits, "_" or "-")';
		}
		return null;
	}

	/** array(present, problem|null, last4|null). Never returns the token. */
	public function tokenState() {
		$t = $this->readToken($why);
		return array('present' => $t !== null, 'problem' => $why, 'last4' => $t === null ? null : substr($t, -4));
	}

	private function readToken(&$why = null) {
		$why = null;
		$f = $this->tokenFile;
		if (!file_exists($f) && !is_link($f)) {
			return null;
		}
		if (is_link($f) || !is_file($f)) {
			$why = 'the token file is not a regular file';
			return null;
		}
		if ((fileperms($f) & 0077) !== 0) {
			$why = 'the token file is readable by other users (it must be mode 0600); store the token again';
			return null;
		}
		if (filesize($f) > 120) {
			$why = 'the token file is too large';
			return null;
		}
		$t = trim((string)@file_get_contents($f));
		if (self::tokenProblem($t) !== null) {
			$why = 'the token file does not contain a valid bot token';
			return null;
		}
		return $t;
	}

	/** Store a token atomically with mode 0600. Returns an error text or null. The text never includes the token. */
	public static function storeToken($file, $token) {
		$token = is_string($token) ? trim($token) : '';
		$why = self::tokenProblem($token);
		if ($why !== null) {
			return $why;
		}
		if (is_link($file)) {
			return 'the token file is not a regular file';
		}
		$dir = dirname($file);
		if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
			return 'cannot create the directory for the token file';
		}
		$tmp = $file . '.tmp' . getmypid();
		$old = umask(0077);
		$fh = @fopen($tmp, 'xb');
		umask($old);
		if ($fh === false) {
			return 'cannot write the token file';
		}
		$ok = fwrite($fh, $token . "\n") === strlen($token) + 1;
		fclose($fh);
		@chmod($tmp, 0600);
		if (!$ok || !@rename($tmp, $file)) {
			@unlink($tmp);
			return 'cannot write the token file';
		}
		@chmod($file, 0600);
		return null;
	}

	/** Delete the token file. Returns true if there is no token afterwards. */
	public static function removeToken($file) {
		if (is_file($file) || is_link($file)) {
			return @unlink($file);
		}
		return true;
	}

	/**
	 * Positive integer ids, at most $max, or null if any item is not one.
	 * An empty string is an empty list (the feature stays off when no chat is listed).
	 */
	public static function idList($text, $max) {
		$text = trim((string)$text);
		if ($text === '') {
			return array();
		}
		$out = array();
		foreach (preg_split('/[\s,]+/', $text, -1, PREG_SPLIT_NO_EMPTY) as $x) {
			if (!preg_match('/\A[1-9][0-9]{0,15}\z/', $x)) {
				return null;
			}
			if (!in_array($x, $out, true)) {
				$out[] = $x;
			}
		}
		return count($out) > $max ? null : $out;
	}

	/* --------------------------------------------------------------- one pass */

	/**
	 * Poll once, handle commands, and send unsent inbound alerts.
	 * $chats and $users are lists of id strings from the runtime config.
	 * $blocker($actor, $action, $ip, $expiresAtMs|null, $nowMs) performs the
	 * firewall change and returns the blocklist result array. It is not called
	 * for /block, for a refused address, or for a chat that is not allowlisted.
	 * Returns a summary. No value in it contains the bot token.
	 */
	public function run(FlowGuardStore $store, array $chats, array $users, $nowMs, $blocker) {
		$summary = array('enabled' => false, 'updates' => 0, 'blocked' => 0, 'reported' => 0, 'detail' => 'off');
		if (!$chats) {
			$this->save($store, $nowMs, 'off', $this->load($store));
			return $summary;
		}
		$token = $this->readToken($why);
		if ($token === null) {
			$summary['detail'] = $why !== null ? $why : 'no bot token stored';
			$this->save($store, $nowMs, $summary['detail'], $this->load($store));
			return $summary;
		}
		$summary['enabled'] = true;
		$state = $this->load($store);
		$problem = $this->guard->problem('https://' . self::HOST . '/getUpdates');
		if ($problem !== null) {
			$summary['detail'] = 'refused: ' . $problem;
			$this->save($store, $nowMs, $summary['detail'], $state);
			return $summary;
		}
		$offset = isset($state['update_offset']) ? (int)$state['update_offset'] : 0;
		$resp = call_user_func($this->http, 'getUpdates', array('offset' => $offset, 'timeout' => 20, 'allowed_updates' => array('message')));
		if (!is_array($resp) || !isset($resp[0], $resp[1]) || (int)$resp[0] !== 200 || !is_array($resp[1]) || empty($resp[1]['ok']) || !isset($resp[1]['result']) || !is_array($resp[1]['result'])) {
			$summary['detail'] = 'telegram unreachable';
			$this->save($store, $nowMs, $summary['detail'], $state);
			return $summary;
		}
		foreach ($resp[1]['result'] as $up) {
			if (!is_array($up) || !isset($up['update_id']) || !is_int($up['update_id'])) {
				continue;
			}
			$state['update_offset'] = max($offset, $up['update_id'] + 1);
			$offset = $state['update_offset'];
			$summary['updates']++;
			$this->onUpdate($store, $state, $up, $chats, $users, $nowMs, $blocker, $summary);
		}
		$summary['reported'] = $this->report($store, $state, $chats, $nowMs);
		$summary['detail'] = $summary['reported'] > 0 ? ('reported ' . $summary['reported']) : 'ok';
		$this->save($store, $nowMs, $summary['detail'], $state);
		return $summary;
	}

	private function onUpdate(FlowGuardStore $store, array &$state, array $up, array $chats, array $users, $nowMs, $blocker, array &$summary) {
		$msg = isset($up['message']) && is_array($up['message']) ? $up['message'] : null;
		if ($msg === null || !isset($msg['chat']) || !is_array($msg['chat'])) {
			return;
		}
		$chat = $msg['chat'];
		$type = isset($chat['type']) ? (string)$chat['type'] : '';
		$chatId = isset($chat['id']) && (is_int($chat['id']) || (is_string($chat['id']) && preg_match('/\A[1-9][0-9]{0,15}\z/', $chat['id']))) ? (string)$chat['id'] : '';
		if ($type !== 'private' || $chatId === '' || !in_array($chatId, $chats, true)) {
			if ($chatId !== '') {
				$this->reject($store, $nowMs, $chatId, $type !== 'private' ? 'group chat refused' : 'chat not allowlisted');
			}
			return;
		}
		$from = isset($msg['from']['id']) && (is_int($msg['from']['id']) || (is_string($msg['from']['id']) && preg_match('/\A[1-9][0-9]{0,15}\z/', (string)$msg['from']['id'])))
		    ? (string)$msg['from']['id'] : '';
		if ($users && ($from === '' || !in_array($from, $users, true))) {
			$this->reject($store, $nowMs, $chatId, 'user not allowlisted');
			$this->reply($chatId, 'This Telegram user is not allowed to operate FlowGuard. Nothing was changed.');
			return;
		}
		$cmd = self::command(isset($msg['text']) ? $msg['text'] : '');
		if ($cmd === null) {
			return;
		}
		list($verb, $rest) = $cmd;
		if ($verb === 'test' || $verb === 'start') {
			$this->reply($chatId, self::TEST_TEXT);
			return;
		}
		if ($verb === 'emergency' || $verb === 'disable') {
			$this->reject($store, $nowMs, $chatId, 'emergency disable refused');
			$this->reply($chatId, 'Emergency Disable is only on Services > FlowGuard > Blocked. Nothing was changed.');
			return;
		}
		if ($verb === 'block') {
			$this->begin($store, $state, $chatId, 'block', $rest, $nowMs);
			return;
		}
		if ($verb === 'unblock') {
			$this->begin($store, $state, $chatId, 'unblock', $rest, $nowMs);
			return;
		}
		if ($verb === 'yes') {
			$this->confirm($store, $state, $chatId, $rest, $nowMs, $blocker, $summary);
		}
	}

	private function begin(FlowGuardStore $store, array &$state, $chatId, $action, $rest, $nowMs) {
		if (strpos($rest, '/') !== false) {
			$this->reject($store, $nowMs, $chatId, 'network refused');
			$this->reply($chatId, 'Network blocks are not available from Telegram. Nothing was changed.');
			return;
		}
		$parts = $rest === '' ? array() : preg_split('/\s+/', $rest);
		$permanent = false;
		if ($action === 'block' && $parts && strtolower($parts[count($parts) - 1]) === 'permanent') {
			$permanent = true;
			array_pop($parts);
		}
		if (count($parts) !== 1) {
			$this->reject($store, $nowMs, $chatId, 'bad command');
			$this->reply($chatId, $action === 'block'
			    ? 'Use /block <alert id> or /block <public address>. Add the word permanent only for a block with no expiry. Nothing was changed.'
			    : 'Use /unblock <public address>. Nothing was changed.');
			return;
		}
		$ip = $this->resolveTarget($store, $parts[0], $action);
		if ($ip === null) {
			$this->reject($store, $nowMs, $chatId, 'not a public address');
			$this->reply($chatId, 'That is not one public Internet address from an inbound alert. Nothing was changed.');
			return;
		}
		$code = self::code();
		if (!isset($state['pending']) || !is_array($state['pending'])) {
			$state['pending'] = array();
		}
		$state['pending'][$chatId] = array('code' => $code, 'action' => $action, 'ip' => $ip,
		    'permanent' => $permanent, 'expires_at_ms' => (int)$nowMs + self::CONFIRM_MS);
		$line = $action === 'unblock'
		    ? ('Unblock ' . $ip . '. Nothing is changed yet.')
		    : ('Block ' . $ip . ($permanent ? ' with no expiry' : ' for 24 hours') . '. ' . $this->impact($store, $ip, $nowMs) . ' Nothing is blocked yet.');
		$this->reply($chatId, $line . ' Reply /yes ' . $code . ' within 5 minutes.');
	}

	private function confirm(FlowGuardStore $store, array &$state, $chatId, $rest, $nowMs, $blocker, array &$summary) {
		$pending = isset($state['pending'][$chatId]) && is_array($state['pending'][$chatId]) ? $state['pending'][$chatId] : null;
		$code = trim($rest);
		if ($pending === null || !isset($pending['code'], $pending['expires_at_ms']) || (int)$pending['expires_at_ms'] < $nowMs
		    || !is_string($code) || $code === '' || !hash_equals((string)$pending['code'], $code)) {
			$this->reject($store, $nowMs, $chatId, 'confirmation missing');
			$this->reply($chatId, 'There is nothing waiting to confirm, or the code is wrong or expired. Nothing was changed.');
			return;
		}
		unset($state['pending'][$chatId]);
		$ip = $pending['ip'];
		$action = $pending['action'] === 'unblock' ? 'unblock' : 'block';
		$expires = ($action === 'block' && empty($pending['permanent'])) ? (int)$nowMs + self::BLOCK_MS : null;
		if (!is_callable($blocker)) {
			$this->reject($store, $nowMs, $chatId, 'blocker unavailable');
			$this->reply($chatId, 'FlowGuard could not apply that on the firewall. Nothing was changed.');
			return;
		}
		$actor = array('name' => 'telegram:' . $chatId, 'ip' => 'telegram');
		$res = call_user_func($blocker, $actor, $action, $ip, $expires, $nowMs);
		if (!is_array($res)) {
			$this->reject($store, $nowMs, $chatId, 'blocker unavailable');
			$this->reply($chatId, 'FlowGuard could not apply that on the firewall. Check the Blocked tab.');
			return;
		}
		if (!empty($res['applied'])) {
			if ($action === 'block') {
				$summary['blocked']++;
			}
			if (!empty($res['verified'])) {
				$this->reply($chatId, ($action === 'block' ? 'Blocked ' : 'Unblocked ') . $ip
				    . ($expires !== null ? ' for 24 hours' : '') . '. Confirmed in the packet filter.');
			} else {
				$this->reply($chatId, 'Saved but not confirmed. Check Services > FlowGuard > Blocked.');
			}
			return;
		}
		$why = isset($res['error']) && is_string($res['error']) ? $res['error'] : 'refused';
		if (!empty($res['rejected']) && is_array($res['rejected'])) {
			$first = reset($res['rejected']);
			if (is_string($first) && $first !== '') {
				$why = $first;
			}
		}
		$this->reject($store, $nowMs, $chatId, 'firewall refused');
		$this->reply($chatId, self::clean($why, 300) . ' Nothing was changed.');
	}

	/** Canonical public address, from an inbound alert id or from the text. Null if it must not proceed. */
	private function resolveTarget(FlowGuardStore $store, $arg, $action) {
		if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $arg)) {
			if ($action !== 'block') {
				return null;
			}
			$row = $store->one('SELECT rule_name, source_ip FROM security_alerts WHERE alert_id = :id', array('id' => $arg));
			if ($row === null || !in_array($row['rule_name'], FlowGuardDetect::inboundRuleNames(), true)) {
				return null;
			}
			$arg = $row['source_ip'];
		}
		$p = FlowGuardNet::parse($arg);
		if ($p === null || FlowGuardNet::classify($p) !== FlowGuardNet::PUBLIC_) {
			return null;
		}
		return FlowGuardNet::text($p);
	}

	private function impact(FlowGuardStore $store, $ip, $nowMs) {
		$since = intdiv((int)$nowMs, 1000) - 7 * 86400;
		$row = $store->one("SELECT COUNT(DISTINCT source_ip) AS hosts, COALESCE(SUM(sum_bytes_received),0) AS recv
			FROM hourly_flow_aggregates WHERE destination_ip = :ip AND hour_ts >= :s",
		    array('ip' => $ip, 's' => $since));
		$hosts = $row ? (int)$row['hosts'] : 0;
		$recv = $row ? (int)$row['recv'] : 0;
		return sprintf('In the last 7 days it delivered %.1f MiB to %d LAN hosts.', $recv / 1048576, $hosts);
	}

	private function report(FlowGuardStore $store, array &$state, array $chats, $nowMs) {
		if (!isset($state['sent_ids']) || !is_array($state['sent_ids'])) {
			$state['sent_ids'] = array();
		}
		$rows = $store->all("SELECT alert_id, rule_name, severity, source_ip, observed_behavior, evidence_json, created_at_ms
			FROM security_alerts WHERE created_at_ms >= :c ORDER BY created_at_ms ASC LIMIT 20",
		    array('c' => (int)$nowMs - 86400000));
		$sent = 0;
		foreach ($rows as $r) {
			if (!in_array($r['rule_name'], FlowGuardDetect::inboundRuleNames(), true)) {
				continue;
			}
			if (in_array($r['alert_id'], $state['sent_ids'], true)) {
				continue;
			}
			if ($sent >= 5) {
				break;
			}
			$text = self::alertText($r);
			$ok = true;
			foreach ($chats as $chatId) {
				if (!$this->reply($chatId, $text)) {
					$ok = false;
				}
			}
			if (!$ok) {
				break;
			}
			$state['sent_ids'][] = $r['alert_id'];
			$sent++;
		}
		if (count($state['sent_ids']) > self::MAX_SENT) {
			$state['sent_ids'] = array_slice($state['sent_ids'], -self::MAX_SENT);
		}
		return $sent;
	}

	/**
	 * Send one fixed message to each private chat id. Nothing is blocked.
	 * Returns array(ok, sent, detail). The detail never contains the bot token.
	 */
	public function sendTest(array $chatIds) {
		$ids = array();
		foreach ($chatIds as $id) {
			if (is_int($id) || (is_string($id) && preg_match('/\A[1-9][0-9]{0,15}\z/', $id))) {
				$s = (string)$id;
				if (!in_array($s, $ids, true)) {
					$ids[] = $s;
				}
			}
		}
		if (!$ids) {
			return array('ok' => false, 'sent' => 0, 'detail' => 'add a private chat id before sending a test');
		}
		if (count($ids) > self::MAX_CHATS) {
			$ids = array_slice($ids, 0, self::MAX_CHATS);
		}
		if ($this->readToken($why) === null) {
			return array('ok' => false, 'sent' => 0, 'detail' => $why !== null ? $why : 'no bot token stored');
		}
		$sent = 0;
		foreach ($ids as $id) {
			if ($this->reply($id, self::TEST_TEXT)) {
				$sent++;
			}
		}
		if ($sent === count($ids)) {
			return array('ok' => true, 'sent' => $sent, 'detail' => 'test message delivered to ' . $sent . ' chat(s)');
		}
		if ($sent > 0) {
			return array('ok' => false, 'sent' => $sent, 'detail' => 'test message delivered to ' . $sent . ' of ' . count($ids) . ' chats');
		}
		return array('ok' => false, 'sent' => 0, 'detail' => 'test message could not be delivered');
	}

	public static function alertText(array $r) {
		$ev = json_decode(isset($r['evidence_json']) ? $r['evidence_json'] : '', true);
		if (!is_array($ev)) {
			$ev = array();
		}
		$ports = array();
		if (isset($ev['top_ports']) && is_array($ev['top_ports'])) {
			foreach ($ev['top_ports'] as $p) {
				if (is_int($p) || (is_string($p) && preg_match('/\A[0-9]{1,5}\z/', $p))) {
					$ports[] = (int)$p;
				}
			}
		}
		$ip = isset($r['source_ip']) ? $r['source_ip'] : '';
		$lines = array(
			'FlowGuard ' . (isset($r['rule_name']) ? $r['rule_name'] : 'alert') . ' (' . (isset($r['severity']) ? $r['severity'] : '') . ')',
			'Public address: ' . $ip,
			'Received: ' . (isset($ev['bytes_received']) ? sprintf('%.1f MiB', ((int)$ev['bytes_received']) / 1048576) : 'unknown') . ' into the LAN',
			'LAN hosts: ' . (isset($ev['lan_hosts']) ? (int)$ev['lan_hosts'] : 0),
			'Ports hit: ' . (isset($ev['ports']) ? (int)$ev['ports'] : 0),
			'Top ports: ' . ($ports ? implode(', ', $ports) : 'none'),
			'Nothing was blocked.',
		);
		if (isset($r['alert_id']) && preg_match('/\A[0-9a-f-]{36}\z/', $r['alert_id'])) {
			$lines[] = 'Block for 24h: /block ' . $r['alert_id'];
		}
		return implode("\n", $lines);
	}

	private function reply($chatId, $text) {
		$problem = $this->guard->problem('https://' . self::HOST . '/sendMessage');
		if ($problem !== null) {
			return false;
		}
		$resp = call_user_func($this->http, 'sendMessage', array('chat_id' => $chatId, 'text' => self::clean($text, 3500)));
		return is_array($resp) && isset($resp[0]) && (int)$resp[0] === 200 && is_array($resp[1]) && !empty($resp[1]['ok']);
	}

	private function reject(FlowGuardStore $store, $nowMs, $chatId, $reason) {
		try {
			$store->auditAppend(array(
				'event_id' => FlowGuardUuid::v5('audit|telegram_reject|' . $chatId . '|' . $reason . '|' . $nowMs . '|' . mt_rand()),
				'occurred_at_ms' => (int)$nowMs, 'actor' => 'telegram:' . $chatId, 'actor_ip' => 'telegram',
				'action' => 'telegram_reject', 'mode' => 'enforce', 'reason' => $reason,
				'firewall_result' => 'not_applicable', 'rollback_status' => 'not_needed',
			));
		} catch (Throwable $t) {
			/* a refused command must not become a firewall change because the audit insert failed */
		}
	}

	private function load(FlowGuardStore $store) {
		$row = $store->one("SELECT metrics_json FROM system_health WHERE component = 'telegram'");
		$m = $row ? json_decode($row['metrics_json'], true) : null;
		if (!is_array($m)) {
			return array('update_offset' => 0, 'pending' => array(), 'sent_ids' => array());
		}
		return array(
			'update_offset' => isset($m['update_offset']) ? (int)$m['update_offset'] : 0,
			'pending' => isset($m['pending']) && is_array($m['pending']) ? $m['pending'] : array(),
			'sent_ids' => isset($m['sent_ids']) && is_array($m['sent_ids']) ? $m['sent_ids'] : array(),
		);
	}

	private function save(FlowGuardStore $store, $nowMs, $detail, array $state) {
		$pending = array();
		foreach ((isset($state['pending']) && is_array($state['pending']) ? $state['pending'] : array()) as $chat => $p) {
			if (!is_array($p) || !isset($p['expires_at_ms']) || (int)$p['expires_at_ms'] < $nowMs) {
				continue;
			}
			$pending[(string)$chat] = array(
				'code' => isset($p['code']) ? (string)$p['code'] : '',
				'action' => (isset($p['action']) && $p['action'] === 'unblock') ? 'unblock' : 'block',
				'ip' => isset($p['ip']) ? (string)$p['ip'] : '',
				'permanent' => !empty($p['permanent']),
				'expires_at_ms' => (int)$p['expires_at_ms'],
			);
		}
		$ids = array();
		foreach ((isset($state['sent_ids']) && is_array($state['sent_ids']) ? $state['sent_ids'] : array()) as $id) {
			if (is_string($id) && preg_match('/\A[0-9a-f-]{36}\z/', $id)) {
				$ids[] = $id;
			}
		}
		$store->setHealth('telegram', 'ok', self::clean($detail, 200), array(
			'update_offset' => isset($state['update_offset']) ? (int)$state['update_offset'] : 0,
			'pending' => $pending,
			'sent_ids' => array_slice($ids, -self::MAX_SENT),
		), (int)$nowMs);
	}

	private static function command($text) {
		$text = is_string($text) ? trim(str_replace("\r", '', $text)) : '';
		if ($text === '' || strlen($text) > 200 || $text[0] !== '/') {
			return null;
		}
		if (!preg_match('/\A\/([A-Za-z]+)(?:@[A-Za-z0-9_]{1,32})?(?:\s+(.*))?\z/s', $text, $m)) {
			return null;
		}
		return array(strtolower($m[1]), isset($m[2]) ? trim($m[2]) : '');
	}

	private static function code() {
		$alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
		$out = '';
		for ($i = 0; $i < 8; $i++) {
			$out .= $alphabet[random_int(0, strlen($alphabet) - 1)];
		}
		return $out;
	}

	private static function clean($v, $max) {
		$s = is_string($v) ? preg_replace('/[\x00-\x1f\x7f]+/', ' ', $v) : '';
		return substr(trim($s), 0, $max);
	}

	/**
	 * The real HTTPS POST. $token is placed in the path Telegram requires and is
	 * never part of the return value. Returns array(status, decoded) or null.
	 */
	/** Production adapter: read the token file and POST. The token is not returned. */
	public static function phpCallFromFile($method, array $payload, $file) {
		$client = new self(function () {
			return null;
		}, function () {
			return array();
		}, $file);
		$why = null;
		$token = $client->readToken($why);
		if (!is_string($token)) {
			return null;
		}
		return self::phpCall($method, $payload, $token);
	}

	public static function phpCall($method, array $payload, $token) {
		if (!in_array($method, array('getUpdates', 'sendMessage'), true) || self::tokenProblem($token) !== null) {
			return null;
		}
		if (strpos($token, '/') !== false) {
			return null;
		}
		$body = json_encode($payload);
		if ($body === false) {
			return null;
		}
		$wait = isset($payload['timeout']) && is_int($payload['timeout']) ? $payload['timeout'] + 5 : 10;
		require_once('/usr/local/pkg/flowguard/intelligence.inc');
		$ctx = stream_context_create(array(
		    'http' => array('method' => 'POST', 'timeout' => $wait, 'follow_location' => 0, 'max_redirects' => 0,
			'ignore_errors' => true, 'protocol_version' => 1.1,
			'header' => "Content-Type: application/json\r\nConnection: close\r\nUser-Agent: FlowGuard-pfSense\r\n",
			'content' => $body),
		    'ssl' => FlowGuardRdap::sslOptions()));
		$fh = @fopen('https://' . self::HOST . '/bot' . $token . '/' . $method, 'rb', false, $ctx);
		if ($fh === false) {
			return null;
		}
		stream_set_timeout($fh, $wait);
		$raw = (string)stream_get_contents($fh, 65536);
		$meta = stream_get_meta_data($fh);
		fclose($fh);
		$status = null;
		foreach (isset($meta['wrapper_data']) && is_array($meta['wrapper_data']) ? $meta['wrapper_data'] : array() as $line) {
			if (is_string($line) && preg_match('#\AHTTP/\S+\s+(\d{3})#', $line, $m)) {
				$status = (int)$m[1];
			}
		}
		$decoded = json_decode($raw, true);
		if ($status === null || !is_array($decoded)) {
			return null;
		}
		return array($status, $decoded);
	}
}

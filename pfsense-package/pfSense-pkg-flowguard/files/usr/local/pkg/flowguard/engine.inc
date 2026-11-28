<?php
/*
 * engine.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Flow engine: classify decoded records into client/remote legs, drop
 * duplicates, pair legs into conversations. Port of the Revision 1.0 Python
 * modules processors/{normalizer,dedupe,pairing}.py and workers/pipeline.py
 * (ADR-011, ADR-016, ADR-020, ADR-023). tests/php/engine_test.php compares the
 * output row-for-row with output frozen from the Python code.
 *
 * Attribution (ADR-011, ADR-020):
 *   LAN observation point:
 *     src in LAN, dst not  -> leg 'c2r', direction 'outbound', client = src
 *     dst in LAN, src not  -> leg 'r2c', direction 'inbound',  client = dst
 *     both in LAN          -> 'lan_to_lan' (excluded from client totals)
 *     neither              -> 'other'
 *   WAN observation point (post-NAT): the endpoint equal to a configured local
 *   firewall address is the client side, otherwise 'other'. WAN rows never feed
 *   LAN host totals.
 *   Other roles -> 'other'.
 * The view (interface, role, local addresses) comes from the record's input
 * interface index, as exported by softflowd (-i idx:iface). A record whose
 * index has no configured view is dropped and counted (unmapped_ifindex),
 * never attributed to a guess.
 *
 * bytes_sent is always client -> remote, bytes_received remote -> client.
 *
 * Pure PHP; no pfSense function is called.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');
require_once('/usr/local/pkg/flowguard/netflow_decoder.inc');

final class FlowGuardUuid {
	/* Fixed namespace for deterministic ids (docs/DATA_MODEL.md). */
	const NS = '6f1c6c3e-5a0e-4e4b-9d36-0d1f6a2b7c11';

	public static function v5($name) {
		$ns = hex2bin(str_replace('-', '', self::NS));
		$b = substr(sha1($ns . $name, true), 0, 16);
		$b[6] = chr((ord($b[6]) & 0x0f) | 0x50);
		$b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
		$x = bin2hex($b);
		return substr($x, 0, 8) . '-' . substr($x, 8, 4) . '-' . substr($x, 12, 4) . '-' .
		    substr($x, 16, 4) . '-' . substr($x, 20);
	}
}

/*
 * Runtime configuration (built by flowguard_build_runtime_config() or by a test):
 *   exporter_id        string
 *   lan_networks       list of CIDR strings (the firewall's LAN-side prefixes)
 *   views              map ifindex(int) => array(interface, role, local_addresses[])
 *   default_view       view used when `views` is empty (single-interface export)
 *   pairing_window_s, pair_tolerance_s, dedupe_ttl_s, dedupe_max_entries,
 *   max_pending_legs
 */
final class FlowGuardEngine {
	public $counters = array(
		'datagrams' => 0, 'decode_errors' => 0, 'unmapped_ifindex' => 0,
		'invalid_records' => 0, 'duplicate_legs' => 0, 'legs' => 0,
	);
	public $pairedCount = 0;
	public $singleCount = 0;

	private $cfg;
	private $decoder;
	private $lan = array();
	private $viewsLocal = array();   /* view key => map packed local address => true */
	private $slots = array();
	private $out = array();
	private $seen = array();
	private $order;
	private $pending = 0;

	public function __construct(array $cfg) {
		$d = array(
			'exporter_id' => 'pfsense', 'lan_networks' => array(), 'views' => array(),
			'default_view' => null, 'pairing_window_s' => 5.0, 'pair_tolerance_s' => 60.0,
			'dedupe_ttl_s' => 600.0, 'dedupe_max_entries' => 100000, 'max_pending_legs' => 100000,
		);
		$this->cfg = array_merge($d, $cfg);
		$this->decoder = new FlowGuardNetflowDecoder();
		$this->order = new SplQueue();
		foreach ($this->cfg['lan_networks'] as $c) {
			$n = FlowGuardNet::parseCidr($c);
			if ($n !== null) {
				$this->lan[] = $n;
			}
		}
		foreach ($this->cfg['views'] as $idx => $v) {
			$this->viewsLocal["i$idx"] = self::localSet($v);
		}
		if ($this->cfg['default_view'] !== null) {
			$this->viewsLocal['default'] = self::localSet($this->cfg['default_view']);
		}
	}

	public function decoderStats() {
		return $this->decoder->stats;
	}

	public function pendingLegs() {
		return $this->pending;
	}

	private static function localSet($view) {
		$set = array();
		$list = isset($view['local_addresses']) ? $view['local_addresses'] : array();
		foreach ($list as $a) {
			$p = FlowGuardNet::parse($a);
			if ($p !== null) {
				$set[$p] = true;
			}
		}
		return $set;
	}

	/** Returns array(view, localSet) or null when the index is not configured. */
	private function viewFor($inputIf) {
		if (!empty($this->cfg['views'])) {
			if (isset($this->cfg['views'][$inputIf]) && $inputIf > 0) {
				return array($this->cfg['views'][$inputIf], $this->viewsLocal["i$inputIf"]);
			}
			return null;
		}
		if ($this->cfg['default_view'] === null) {
			return null;
		}
		return array($this->cfg['default_view'], $this->viewsLocal['default']);
	}

	/** Process one datagram. Returns the number of legs accepted. */
	public function handleDatagram($data, $now) {
		$this->counters['datagrams']++;
		try {
			$records = $this->decoder->decode($data, $this->cfg['exporter_id']);
		} catch (FlowGuardDecodeError $e) {
			$this->counters['decode_errors']++;
			return 0;
		}
		$accepted = 0;
		foreach ($records as $rec) {
			$vw = $this->viewFor($rec['input_if']);
			if ($vw === null) {
				$this->counters['unmapped_ifindex']++;
				continue;
			}
			$leg = $this->normalize($vw[0], $vw[1], $rec);
			if ($leg === null) {
				$this->counters['invalid_records']++;
				continue;
			}
			if ($this->isDuplicate($leg['leg_id'], $now)) {
				$this->counters['duplicate_legs']++;
				continue;
			}
			$this->counters['legs']++;
			$accepted++;
			foreach ($this->pairAdd($leg, $now) as $row) {
				$this->out[] = $row;
			}
			if ($this->pending > $this->cfg['max_pending_legs']) {
				/* bounded memory: emit everything waiting as single-direction rows */
				foreach ($this->pairExpire($now, true) as $row) {
					$this->out[] = $row;
				}
			}
		}
		return $accepted;
	}

	/** Rows ready to write (pairing completed or window expired). */
	public function flushReady($now, $force = false) {
		foreach ($this->pairExpire($now, $force) as $row) {
			$this->out[] = $row;
		}
		$rows = $this->out;
		$this->out = array();
		return $rows;
	}

	/* ---------------------------------------------------------- normalize */

	private function legId($view, array $rec) {
		$name = $this->cfg['exporter_id'] . '|' . $view['interface'] . '|' .
		    $rec['src_ip'] . ':' . $rec['src_port'] . '>' . $rec['dst_ip'] . ':' . $rec['dst_port'] .
		    '/' . $rec['protocol'] . '|' . $rec['first_ms'] . '|' . $rec['last_ms'] . '|' .
		    $rec['bytes'] . '|' . $rec['packets'];
		return FlowGuardUuid::v5($name);
	}

	private function normalize(array $view, array $local, array $rec) {
		$src = FlowGuardNet::parse($rec['src_ip']);
		$dst = FlowGuardNet::parse($rec['dst_ip']);
		if ($src === null || $dst === null) {
			return null;
		}
		$side = 'c2r';
		$direction = 'other';
		$cIp = $rec['src_ip'];
		$cPort = $rec['src_port'];
		$rIp = $rec['dst_ip'];
		$rPort = $rec['dst_port'];

		if ($view['role'] === 'lan') {
			$sIn = FlowGuardNet::inAny($src, $this->lan);
			$dIn = FlowGuardNet::inAny($dst, $this->lan);
			if ($sIn && !$dIn) {
				$side = 'c2r';
				$direction = 'outbound';
			} elseif ($dIn && !$sIn) {
				$side = 'r2c';
				$direction = 'inbound';
				$cIp = $rec['dst_ip'];
				$cPort = $rec['dst_port'];
				$rIp = $rec['src_ip'];
				$rPort = $rec['src_port'];
			} elseif ($sIn && $dIn) {
				$side = 'c2r';
				$direction = 'lan_to_lan';
			}
		} elseif ($view['role'] === 'wan') {
			$sLoc = isset($local[$src]);
			$dLoc = isset($local[$dst]);
			if ($sLoc && !$dLoc) {
				$side = 'c2r';
				$direction = 'outbound';
			} elseif ($dLoc && !$sLoc) {
				$side = 'r2c';
				$direction = 'inbound';
				$cIp = $rec['dst_ip'];
				$cPort = $rec['dst_port'];
				$rIp = $rec['src_ip'];
				$rPort = $rec['src_port'];
			}
		}

		return array(
			'leg_id' => $this->legId($view, $rec),
			'exporter_id' => $this->cfg['exporter_id'], 'interface' => $view['interface'],
			'role' => $view['role'], 'side' => $side, 'direction' => $direction,
			'client_ip' => $cIp, 'client_port' => $cPort, 'remote_ip' => $rIp, 'remote_port' => $rPort,
			'protocol' => $rec['protocol'], 'bytes' => $rec['bytes'], 'packets' => $rec['packets'],
			'first_ms' => $rec['first_ms'], 'last_ms' => $rec['last_ms'],
			'tcp_flags' => $rec['tcp_flags'], 'time_approx' => $rec['time_approx'],
		);
	}

	/* ------------------------------------------------------------- dedupe */

	private function isDuplicate($legId, $now) {
		$cutoff = $now - $this->cfg['dedupe_ttl_s'];
		while (!$this->order->isEmpty() && $this->order->bottom()[1] < $cutoff) {
			$e = $this->order->dequeue();
			if (isset($this->seen[$e[0]]) && $this->seen[$e[0]] === $e[1]) {
				unset($this->seen[$e[0]]);
			}
		}
		if (isset($this->seen[$legId])) {
			return true;
		}
		$this->seen[$legId] = $now;
		$this->order->enqueue(array($legId, $now));
		while (count($this->seen) > $this->cfg['dedupe_max_entries'] && !$this->order->isEmpty()) {
			$e = $this->order->dequeue();
			if (isset($this->seen[$e[0]]) && $this->seen[$e[0]] === $e[1]) {
				unset($this->seen[$e[0]]);
			}
		}
		return false;
	}

	/* ------------------------------------------------------------ pairing */

	private static function pairKey(array $l) {
		return implode('|', array($l['exporter_id'], $l['interface'], $l['client_ip'],
		    $l['client_port'], $l['remote_ip'], $l['remote_port'], $l['protocol']));
	}

	private static function eventId() {
		$ids = array();
		foreach (func_get_args() as $l) {
			$ids[] = $l['leg_id'];
		}
		sort($ids, SORT_STRING);
		return FlowGuardUuid::v5(implode('|', $ids));
	}

	private static function singleRow(array $leg) {
		$sent = ($leg['side'] === 'c2r');
		return array(
			'event_id' => self::eventId($leg),
			'flow_start_ms' => $leg['first_ms'], 'flow_end_ms' => $leg['last_ms'],
			'exporter_id' => $leg['exporter_id'], 'interface' => $leg['interface'], 'role' => $leg['role'],
			'source_ip' => $leg['client_ip'], 'source_port' => $leg['client_port'],
			'destination_ip' => $leg['remote_ip'], 'destination_port' => $leg['remote_port'],
			'protocol' => $leg['protocol'], 'direction' => $leg['direction'],
			'pairing_status' => 'single_direction',
			'bytes_sent' => $sent ? $leg['bytes'] : 0, 'bytes_received' => $sent ? 0 : $leg['bytes'],
			'packets_sent' => $sent ? $leg['packets'] : 0, 'packets_received' => $sent ? 0 : $leg['packets'],
			'tcp_flags' => $leg['tcp_flags'], 'time_approx' => $leg['time_approx'],
			'application_protocol' => 'Unknown',
		);
	}

	private static function pairedRow(array $a, array $b) {
		if ($a['side'] === 'c2r') {
			$c2r = $a;
			$r2c = $b;
		} else {
			$c2r = $b;
			$r2c = $a;
		}
		/* Initiator inference: the leg that started first. Ties -> client side. */
		$first = ($c2r['first_ms'] <= $r2c['first_ms']) ? $c2r : $r2c;
		return array(
			'event_id' => self::eventId($a, $b),
			'flow_start_ms' => min($c2r['first_ms'], $r2c['first_ms']),
			'flow_end_ms' => max($c2r['last_ms'], $r2c['last_ms']),
			'exporter_id' => $c2r['exporter_id'], 'interface' => $c2r['interface'], 'role' => $c2r['role'],
			'source_ip' => $c2r['client_ip'], 'source_port' => $c2r['client_port'],
			'destination_ip' => $c2r['remote_ip'], 'destination_port' => $c2r['remote_port'],
			'protocol' => $c2r['protocol'], 'direction' => $first['direction'],
			'pairing_status' => 'paired',
			'bytes_sent' => $c2r['bytes'], 'bytes_received' => $r2c['bytes'],
			'packets_sent' => $c2r['packets'], 'packets_received' => $r2c['packets'],
			'tcp_flags' => $c2r['tcp_flags'] | $r2c['tcp_flags'],
			'time_approx' => ($c2r['time_approx'] || $r2c['time_approx']),
			'application_protocol' => 'Unknown',
		);
	}

	private function pairAdd(array $leg, $now) {
		if ($leg['direction'] !== 'outbound' && $leg['direction'] !== 'inbound') {
			$this->singleCount++;
			return array(self::singleRow($leg));
		}
		$key = self::pairKey($leg);
		if (!isset($this->slots[$key])) {
			$this->slots[$key] = array('c2r' => array(), 'r2c' => array());
		}
		$this->slots[$key][$leg['side']][] = array('leg' => $leg, 'arrived' => $now);
		$this->pending++;

		$tolMs = (int)($this->cfg['pair_tolerance_s'] * 1000);
		$out = array();
		$slot = &$this->slots[$key];
		while (!empty($slot['c2r']) && !empty($slot['r2c'])) {
			$a = $slot['c2r'][0]['leg'];
			$b = $slot['r2c'][0]['leg'];
			if (abs($a['first_ms'] - $b['first_ms']) <= $tolMs) {
				array_shift($slot['c2r']);
				array_shift($slot['r2c']);
				$this->pending -= 2;
				$out[] = self::pairedRow($a, $b);
				$this->pairedCount++;
			} else {
				/* heads belong to different periods: the older one has no partner */
				$older = ($a['first_ms'] < $b['first_ms']) ? 'c2r' : 'r2c';
				$e = array_shift($slot[$older]);
				$this->pending--;
				$out[] = self::singleRow($e['leg']);
				$this->singleCount++;
			}
		}
		$empty = empty($slot['c2r']) && empty($slot['r2c']);
		unset($slot);
		if ($empty) {
			unset($this->slots[$key]);
		}
		return $out;
	}

	private function pairExpire($now, $force) {
		$out = array();
		$window = $this->cfg['pairing_window_s'];
		foreach ($this->slots as $key => &$slot) {
			foreach (array('c2r', 'r2c') as $dir) {
				while (!empty($slot[$dir]) && ($force || $now - $slot[$dir][0]['arrived'] >= $window)) {
					$e = array_shift($slot[$dir]);
					$this->pending--;
					$out[] = self::singleRow($e['leg']);
					$this->singleCount++;
				}
			}
			if (empty($slot['c2r']) && empty($slot['r2c'])) {
				unset($this->slots[$key]);
			}
		}
		unset($slot);
		return $out;
	}
}

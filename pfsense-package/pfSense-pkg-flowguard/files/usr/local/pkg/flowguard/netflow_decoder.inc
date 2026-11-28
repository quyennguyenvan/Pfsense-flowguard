<?php
/*
 * netflow_decoder.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * NetFlow v9 and IPFIX decoder (own implementation, ADR-014, ported to PHP by
 * ADR-023 from the retired Revision 1.0 Python module netflow_decoder.py, not included in this repository). Output is
 * compared with the Python decoder on real softflowd datagrams by
 * tests/php/engine_test.php.
 *
 * Security: input is UDP from softflowd on loopback, but it is still treated as
 * untrusted. Every read is bounds-checked; malformed packets throw
 * FlowGuardDecodeError (counted by the caller), never a PHP warning. Template
 * storage is capped per exporter. Counter values are clamped to 2^50 so a
 * hostile 8-byte value cannot overflow PHP/SQLite integers.
 *
 * Supported information elements (v9 field types == IPFIX IE ids for these):
 *   1 octets, 2 packets, 4 protocol, 5 tos, 6 tcp flags, 7/11 L4 ports,
 *   8/12 IPv4 src/dst, 10/14 input/output ifIndex, 21/22 last/first switched
 *   (sysUpTime relative), 27/28 IPv6 src/dst, 32/139 ICMP type/code,
 *   60 ip version, 61 direction, 136 flow end reason,
 *   IPFIX only: 150/151 start/end seconds, 152/153 start/end milliseconds,
 *   160 systemInitTimeMilliseconds (options data).
 * Not supported (records skipped and counted): sampling adjustment,
 * enterprise-specific IEs (parsed past, ignored), bidirectional (reverse
 * information element) IPFIX records. Do not enable softflowd "bi-flows".
 */

class FlowGuardDecodeError extends Exception {
}

final class FlowGuardNetflowDecoder {
	const MAX_TEMPLATES_PER_EXPORTER = 512;
	const MAX_FIELDS_PER_TEMPLATE = 256;
	const U32 = 0xFFFFFFFF;
	const MAX_FLOW_SPAN_MS = 604800000;   /* 7 days */
	const MAX_EXPORT_LAG_MS = 21600000;   /* 6 hours */
	const CLAMP = 1125899906842624;       /* 2^50 */

	private $templates = array();
	private $perExporter = array();
	private $initTimeMs = array();

	public $stats = array(
		'datagrams' => 0, 'records' => 0, 'skipped_no_template' => 0,
		'skipped_incomplete_record' => 0, 'templates_learned' => 0,
		'options_records' => 0, 'errors' => 0,
	);

	/** Decode one datagram; throws FlowGuardDecodeError on malformed input. */
	public function decode($data, $exporter) {
		$this->stats['datagrams']++;
		try {
			if (strlen($data) < 2) {
				throw new FlowGuardDecodeError('too short');
			}
			$version = (ord($data[0]) << 8) | ord($data[1]);
			if ($version === 9) {
				return $this->decodeV9($data, $exporter);
			}
			if ($version === 10) {
				return $this->decodeIpfix($data, $exporter);
			}
			throw new FlowGuardDecodeError('unsupported export version ' . $version);
		} catch (FlowGuardDecodeError $e) {
			$this->stats['errors']++;
			throw $e;
		} catch (Throwable $e) {
			$this->stats['errors']++;
			throw new FlowGuardDecodeError('malformed: ' . $e->getMessage());
		}
	}

	/* ------------------------------------------------------------ helpers */

	private static function need($data, $off, $n) {
		if ($n < 0 || $off < 0 || $off + $n > strlen($data)) {
			throw new FlowGuardDecodeError("truncated: need $n bytes at $off, have " . strlen($data));
		}
	}

	private static function u16($data, $off) {
		self::need($data, $off, 2);
		return (ord($data[$off]) << 8) | ord($data[$off + 1]);
	}

	private static function u32($data, $off) {
		self::need($data, $off, 4);
		return (ord($data[$off]) << 24) | (ord($data[$off + 1]) << 16)
		    | (ord($data[$off + 2]) << 8) | ord($data[$off + 3]);
	}

	/** Big-endian unsigned integer of any length, clamped to 2^50. */
	private static function uint($b) {
		$v = 0;
		$n = strlen($b);
		for ($i = 0; $i < $n; $i++) {
			$v = ($v << 8) | ord($b[$i]);
			if ($v > self::CLAMP) {
				return self::CLAMP;
			}
		}
		return $v;
	}

	private static function addr($raw) {
		$n = strlen($raw);
		if ($n !== 4 && $n !== 16) {
			return null;
		}
		return FlowGuardNet::text($raw);
	}

	/* ---------------------------------------------------------- templates */

	private function storeTemplate($exporter, $proto, $domain, array $tpl) {
		$key = "$exporter|$proto|$domain|{$tpl['tid']}";
		if (!isset($this->templates[$key])) {
			$ek = "$exporter|$proto|$domain";
			$cnt = isset($this->perExporter[$ek]) ? $this->perExporter[$ek] : 0;
			if ($cnt >= self::MAX_TEMPLATES_PER_EXPORTER) {
				throw new FlowGuardDecodeError('template limit exceeded for exporter');
			}
			$this->perExporter[$ek] = $cnt + 1;
			$this->stats['templates_learned']++;
		}
		$fixed = 0;
		foreach ($tpl['fields'] as $f) {
			$fixed += $f[1];
		}
		$tpl['fixed'] = $fixed;
		$this->templates[$key] = $tpl;
	}

	private function dropTemplate($exporter, $proto, $domain, $tid) {
		$key = "$exporter|$proto|$domain|$tid";
		if (isset($this->templates[$key])) {
			unset($this->templates[$key]);
			$ek = "$exporter|$proto|$domain";
			$this->perExporter[$ek] = max(0, (isset($this->perExporter[$ek]) ? $this->perExporter[$ek] : 1) - 1);
		}
	}

	/* --------------------------------------------------------- NetFlow v9 */

	private function decodeV9($data, $exporter) {
		self::need($data, 0, 20);
		$uptime = self::u32($data, 4);
		$secs = self::u32($data, 8);
		$sourceId = self::u32($data, 16);
		$exportMs = $secs * 1000;
		$records = array();
		$off = 20;
		$len = strlen($data);
		while ($off < $len) {
			self::need($data, $off, 4);
			$fsid = self::u16($data, $off);
			$flen = self::u16($data, $off + 2);
			if ($flen < 4) {
				throw new FlowGuardDecodeError('flowset length < 4');
			}
			self::need($data, $off, $flen);
			$body = substr($data, $off + 4, $flen - 4);
			if ($fsid === 0) {
				$this->v9Templates($body, $exporter, $sourceId);
			} elseif ($fsid === 1) {
				$this->v9OptionsTemplates($body, $exporter, $sourceId);
			} elseif ($fsid >= 256) {
				foreach ($this->v9Data($body, $fsid, $exporter, $sourceId, $uptime, $exportMs) as $r) {
					$records[] = $r;
				}
			}
			/* ids 2..255 are reserved: ignored */
			$off += $flen;
		}
		return $records;
	}

	private function v9Templates($body, $exporter, $sourceId) {
		$p = 0;
		$blen = strlen($body);
		while ($p + 4 <= $blen) {
			$tid = self::u16($body, $p);
			$fcount = self::u16($body, $p + 2);
			$p += 4;
			if ($fcount === 0) {
				$this->dropTemplate($exporter, 'v9', $sourceId, $tid);
				continue;
			}
			if ($tid < 256 || $fcount > self::MAX_FIELDS_PER_TEMPLATE) {
				throw new FlowGuardDecodeError('bad template id or field count');
			}
			self::need($body, $p, $fcount * 4);
			$fields = array();
			for ($i = 0; $i < $fcount; $i++) {
				$fields[] = array(self::u16($body, $p + $i * 4), self::u16($body, $p + $i * 4 + 2), null);
			}
			$p += $fcount * 4;
			$this->storeTemplate($exporter, 'v9', $sourceId, array(
				'tid' => $tid, 'fields' => $fields, 'is_options' => false,
				'scope_count' => 0, 'var_length' => false));
		}
	}

	private function v9OptionsTemplates($body, $exporter, $sourceId) {
		$p = 0;
		$blen = strlen($body);
		while ($p + 6 <= $blen) {
			$tid = self::u16($body, $p);
			$scopeLen = self::u16($body, $p + 2);
			$optLen = self::u16($body, $p + 4);
			$p += 6;
			if ($scopeLen % 4 || $optLen % 4) {
				throw new FlowGuardDecodeError('bad options template lengths');
			}
			$total = $scopeLen + $optLen;
			self::need($body, $p, $total);
			$fields = array();
			for ($i = 0; $i < intdiv($total, 4); $i++) {
				$fields[] = array(self::u16($body, $p + $i * 4), self::u16($body, $p + $i * 4 + 2), null);
			}
			$p += $total;
			if ($tid >= 256 && count($fields) <= self::MAX_FIELDS_PER_TEMPLATE) {
				$this->storeTemplate($exporter, 'v9', $sourceId, array(
					'tid' => $tid, 'fields' => $fields, 'is_options' => true,
					'scope_count' => intdiv($scopeLen, 4), 'var_length' => false));
			}
			/* remaining bytes < 6 are padding */
		}
	}

	private function v9Data($body, $tid, $exporter, $sourceId, $uptime, $exportMs) {
		$key = "$exporter|v9|$sourceId|$tid";
		if (!isset($this->templates[$key])) {
			$this->stats['skipped_no_template']++;
			return array();
		}
		$tpl = $this->templates[$key];
		$recLen = $tpl['fixed'];
		if ($recLen <= 0) {
			return array();
		}
		$n = intdiv(strlen($body), $recLen);
		if ($tpl['is_options']) {
			$this->stats['options_records'] += $n;
			return array();
		}
		$out = array();
		for ($i = 0; $i < $n; $i++) {
			$vals = self::splitFixed($body, $i * $recLen, $tpl);
			$rec = $this->toRecord($vals, $uptime, $exportMs, null, false);
			if ($rec === null) {
				$this->stats['skipped_incomplete_record']++;
			} else {
				$out[] = $rec;
				$this->stats['records']++;
			}
		}
		return $out;
	}

	/* -------------------------------------------------------------- IPFIX */

	private function decodeIpfix($data, $exporter) {
		self::need($data, 0, 16);
		$length = self::u16($data, 2);
		$exportTime = self::u32($data, 4);
		$domain = self::u32($data, 12);
		if ($length !== strlen($data)) {
			throw new FlowGuardDecodeError('IPFIX length field does not match datagram size');
		}
		$exportMs = $exportTime * 1000;
		$records = array();
		$off = 16;
		$len = strlen($data);
		while ($off < $len) {
			self::need($data, $off, 4);
			$sid = self::u16($data, $off);
			$slen = self::u16($data, $off + 2);
			if ($slen < 4) {
				throw new FlowGuardDecodeError('set length < 4');
			}
			self::need($data, $off, $slen);
			$body = substr($data, $off + 4, $slen - 4);
			if ($sid === 2) {
				$this->ipfixTemplates($body, $exporter, $domain, false);
			} elseif ($sid === 3) {
				$this->ipfixTemplates($body, $exporter, $domain, true);
			} elseif ($sid >= 256) {
				foreach ($this->ipfixData($body, $sid, $exporter, $domain, $exportMs) as $r) {
					$records[] = $r;
				}
			}
			$off += $slen;
		}
		return $records;
	}

	private function ipfixTemplates($body, $exporter, $domain, $options) {
		$p = 0;
		$blen = strlen($body);
		$hdr = $options ? 6 : 4;
		while ($p + $hdr <= $blen) {
			$tid = self::u16($body, $p);
			$fcount = self::u16($body, $p + 2);
			$scopeCount = $options ? self::u16($body, $p + 4) : 0;
			$p += $hdr;
			if ($fcount === 0 && !$options) {
				$this->dropTemplate($exporter, 'ipfix', $domain, $tid);
				continue;
			}
			if ($tid < 256 || $fcount > self::MAX_FIELDS_PER_TEMPLATE || $scopeCount > $fcount) {
				throw new FlowGuardDecodeError('bad IPFIX template header');
			}
			$fields = array();
			$var = false;
			for ($i = 0; $i < $fcount; $i++) {
				self::need($body, $p, 4);
				$ie = self::u16($body, $p);
				$flen = self::u16($body, $p + 2);
				$p += 4;
				$ent = null;
				if ($ie & 0x8000) {
					$ent = self::u32($body, $p);
					$p += 4;
					$ie &= 0x7FFF;
				}
				if ($flen === 0xFFFF) {
					$var = true;
				}
				$fields[] = array($ie, $flen, $ent);
			}
			$this->storeTemplate($exporter, 'ipfix', $domain, array(
				'tid' => $tid, 'fields' => $fields, 'is_options' => $options,
				'scope_count' => $scopeCount, 'var_length' => $var));
		}
	}

	private function ipfixData($body, $sid, $exporter, $domain, $exportMs) {
		$key = "$exporter|ipfix|$domain|$sid";
		if (!isset($this->templates[$key])) {
			$this->stats['skipped_no_template']++;
			return array();
		}
		$tpl = $this->templates[$key];
		$ik = "$exporter|$domain";
		$initMs = isset($this->initTimeMs[$ik]) ? $this->initTimeMs[$ik] : null;
		$out = array();
		$p = 0;
		$minLen = 0;
		foreach ($tpl['fields'] as $f) {
			if ($f[1] !== 0xFFFF) {
				$minLen += $f[1];
			}
		}
		if ($minLen <= 0 && !$tpl['var_length']) {
			return array();
		}
		$blen = strlen($body);
		while ($p + $minLen <= $blen && $p < $blen) {
			list($vals, $p) = self::splitIpfix($body, $p, $tpl);
			if ($tpl['is_options']) {
				$this->stats['options_records']++;
				if (isset($vals[160]) && strlen($vals[160]) === 8) {
					$this->initTimeMs[$ik] = self::uint($vals[160]);
				}
				continue;
			}
			$rec = $this->toRecord($vals, null, $exportMs, $initMs, true);
			if ($rec === null) {
				$this->stats['skipped_incomplete_record']++;
			} else {
				$out[] = $rec;
				$this->stats['records']++;
			}
		}
		return $out;
	}

	/* ------------------------------------------------------ field helpers */

	private static function splitFixed($body, $base, array $tpl) {
		$vals = array();
		$p = $base;
		foreach ($tpl['fields'] as $f) {
			if ($f[2] === null) {
				$vals[$f[0]] = substr($body, $p, $f[1]);
			}
			$p += $f[1];
		}
		return $vals;
	}

	private static function splitIpfix($body, $p, array $tpl) {
		$vals = array();
		foreach ($tpl['fields'] as $f) {
			$flen = $f[1];
			if ($flen === 0xFFFF) {
				self::need($body, $p, 1);
				$flen = ord($body[$p]);
				$p += 1;
				if ($flen === 255) {
					$flen = self::u16($body, $p);
					$p += 2;
				}
			}
			self::need($body, $p, $flen);
			if ($f[2] === null) {
				$vals[$f[0]] = substr($body, $p, $flen);
			}
			$p += $flen;
		}
		return array($vals, $p);
	}

	private function toRecord(array $v, $uptime, $exportMs, $initMs, $ipfix) {
		if (isset($v[8]) && isset($v[12])) {
			$src = self::addr($v[8]);
			$dst = self::addr($v[12]);
			$ver = 4;
		} elseif (isset($v[27]) && isset($v[28])) {
			$src = self::addr($v[27]);
			$dst = self::addr($v[28]);
			$ver = 6;
		} else {
			return null;
		}
		if ($src === null || $dst === null || !isset($v[1]) || !isset($v[2]) || !isset($v[4])) {
			return null;
		}
		$proto = self::uint($v[4]);
		$sport = isset($v[7]) ? self::uint($v[7]) : 0;
		$dport = isset($v[11]) ? self::uint($v[11]) : 0;
		$icmp = null;
		foreach (array(32, 139) as $ie) {
			if (isset($v[$ie])) {
				$icmp = self::uint($v[$ie]);
			}
		}
		if ($icmp !== null && ($proto === 1 || $proto === 58)) {
			/* present ICMP type/code like many tools: dport = type<<8|code */
			$dport = $icmp;
		}
		list($first, $last, $approx) = self::times($v, $uptime, $exportMs, $initMs, $ipfix);
		return array(
			'src_ip' => $src, 'dst_ip' => $dst, 'src_port' => $sport, 'dst_port' => $dport,
			'protocol' => $proto, 'bytes' => self::uint($v[1]), 'packets' => self::uint($v[2]),
			'first_ms' => $first, 'last_ms' => $last, 'time_approx' => $approx,
			'input_if' => isset($v[10]) ? self::uint($v[10]) : 0,
			'output_if' => isset($v[14]) ? self::uint($v[14]) : 0,
			'tcp_flags' => isset($v[6]) ? self::uint($v[6]) : 0,
			'ip_version' => $ver, 'icmp_type_code' => $icmp,
			'end_reason' => isset($v[136]) ? self::uint($v[136]) : null,
			'exporter_direction' => isset($v[61]) ? self::uint($v[61]) : null,
		);
	}

	private static function times(array $v, $uptime, $exportMs, $initMs, $ipfix) {
		$first = $last = null;
		if (isset($v[152]) && isset($v[153])) {
			$first = self::uint($v[152]);
			$last = self::uint($v[153]);
		} elseif (isset($v[150]) && isset($v[151])) {
			$first = self::uint($v[150]) * 1000;
			$last = self::uint($v[151]) * 1000;
		} elseif (isset($v[22]) && isset($v[21])) {
			$fs = self::uint($v[22]);
			$ls = self::uint($v[21]);
			if (!$ipfix && $uptime !== null) {
				$first = $exportMs - (($uptime - $fs) & self::U32);
				$last = $exportMs - (($uptime - $ls) & self::U32);
			} elseif ($ipfix && $initMs !== null) {
				$first = $initMs + $fs;
				$last = $initMs + $ls;
			}
		}
		$ok = ($first !== null && $last !== null
		    && $last - $first >= 0 && $last - $first <= self::MAX_FLOW_SPAN_MS
		    && $first <= $exportMs + 5000
		    && $last <= $exportMs + 5000
		    && $exportMs - $last <= self::MAX_EXPORT_LAG_MS);
		if (!$ok) {
			return array($exportMs, $exportMs, true);
		}
		return array((int)$first, (int)$last, false);
	}
}

<?php
/* Simulated packet filter for offline block-list tests. Not part of the package. */
class Pf {
	public $time = 1700000000.0;
	public $table = null;
	public $netTable = null;
	public $applyAt = null;
	public $delay = 0;
	public $reloads = 0;
	public $kills = array();
	public $pfctlMissing = false;
	public $killFail = false;
	public $ifaces = array('wan', 'lan', 'opt1');
	public $protected = array();
	public $writeResult = true;
	public $writes = array();
	public $slept = 0.0;

	public function applyNow() {
		$tabs = array();
		foreach (array('FLOWGUARD_BLOCKLIST', 'FLOWGUARD_BLOCKNETS') as $name) {
			$al = array();
			foreach (config_get_path('aliases/alias', array()) as $a) {
				if ($a['name'] === $name) {
					$al = preg_split('/\s+/', trim($a['address']), -1, PREG_SPLIT_NO_EMPTY);
				}
			}
			$live = false;
			foreach (config_get_path('filter/rule', array()) as $r) {
				$refs = (isset($r['source']['address']) && $r['source']['address'] === $name) || (isset($r['destination']['address']) && $r['destination']['address'] === $name);
				if ($refs && isset($r['descr']) && strpos($r['descr'], 'FlowGuard block list') === 0 && !isset($r['disabled'])) {
					$live = true;
				}
			}
			$tabs[$name] = $live ? $al : null;
		}
		$this->table = $tabs['FLOWGUARD_BLOCKLIST'];
		$this->netTable = $tabs['FLOWGUARD_BLOCKNETS'];
	}
	public function maybeApply() {
		if ($this->applyAt !== null && $this->time >= $this->applyAt) {
			$this->applyAt = null;
			$this->applyNow();
		}
	}
	public function env() {
		$pf = $this;
		return array(
		    'get' => function ($p, $d = null) { return config_get_path($p, $d); },
		    'set' => function ($p, $v) { config_set_path($p, $v); },
		    'del' => function ($p) { config_del_path($p); },
		    'write' => function ($desc) use ($pf) {
			$pf->writes[] = $desc;
			return $pf->writeResult;
		    },
		    'reload' => function () use ($pf) {
			$pf->reloads++;
			$pf->applyAt = $pf->time + $pf->delay;
			$pf->maybeApply();
		    },
		    'pfctl' => function (array $a) use ($pf) {
			if ($pf->pfctlMissing) {
				return null;
			}
			$pf->maybeApply();
			if ($a === array('-t', 'FLOWGUARD_BLOCKLIST', '-T', 'show') || $a === array('-t', 'FLOWGUARD_BLOCKNETS', '-T', 'show')) {
				$tab = $a[1] === 'FLOWGUARD_BLOCKLIST' ? $pf->table : $pf->netTable;
				if ($tab === null) {
					return array(1, 'pfctl: Table does not exist.');
				}
				return array(0, implode("\n", array_map(function ($x) { return '   ' . $x; }, $tab)));
			}
			if ($a[0] === '-k') {
				$pf->kills[] = $a;
				return $pf->killFail ? array(1, 'error') : array(0, '1 states killed.');
			}
			return array(2, 'unsupported');
		    },
		    'sleep' => function ($s) use ($pf) { $pf->time += $s; $pf->slept += $s; },
		    'now' => function () use ($pf) { return $pf->time; },
		    'interfaces' => function () use ($pf) { return $pf->ifaces; },
		    'protected' => function () use ($pf) { return $pf->protected; },
		    'lockfile' => function () { return FLOWGUARD_FIREWALL_LOCK; },
		);
	}
}

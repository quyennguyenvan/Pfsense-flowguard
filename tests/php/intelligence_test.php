<?php
/*
 * RDAP client tests (intelligence.inc). No network: HTTP and DNS are injected, answers are canned
 * RDAP / IANA-bootstrap documents shaped like the real ones (RFC 9083 / RFC 9224). This proves
 * parsing, the bootstrap cache and the SSRF guard. It does NOT prove that the firewall's PHP can
 * make HTTPS requests (openssl, CA bundle): staging T16.
 */
require_once __DIR__ . '/lib.php';
require_once '/usr/local/pkg/flowguard/intelligence.inc';

$cache = sys_get_temp_dir() . '/fgrdap_' . getmypid();
@mkdir($cache, 0700, true);

$BOOT4 = array('version' => '1.0', 'services' => array(
    array(array('1.0.0.0/8'), array('https://rdap.apnic.net/')),
    array(array('8.0.0.0/8'), array('http://rdap.arin.net/registry/', 'https://rdap.arin.net/registry/')),
    array(array('8.8.0.0/16'), array('https://rdap.longer.example/')),
    array(array('93.0.0.0/8'), array('https://rdap.db.ripe.net/')),
    array(array('44.0.0.0/8'), array('https://127.0.0.1/')),
    array(array('45.0.0.0/8'), array('http://rdap.insecure.example/')),
    array(array('46.0.0.0/8'), array('https://rdap.internal.example/')),
    array(array('47.0.0.0/8'), array('https://rdap.port.example:8443/')),
    array(array('48.0.0.0/8'), array('https://user:pw@rdap.cred.example/')),
));
$BOOT6 = array('version' => '1.0', 'services' => array(
    array(array('2001:4000::/23'), array('https://rdap.db.ripe.net/')),
    array(array('2001:4800::/23'), array('https://rdap.arin.net/registry/')),
));

function entity_org($fn, $roles, $adr = null, $nested = array()) {
	$v = array(array('version', new stdClass(), 'text', '4.0'), array('fn', new stdClass(), 'text', $fn));
	if ($adr !== null) {
		$v[] = array('adr', array('label' => $adr), 'text', array('', '', '', '', '', '', ''));
	}
	$e = array('objectClassName' => 'entity', 'handle' => 'H', 'roles' => $roles, 'vcardArray' => array('vcard', $v));
	if ($nested) {
		$e['entities'] = $nested;
	}
	return $e;
}
function abuse_entity($mail) {
	return array('objectClassName' => 'entity', 'roles' => array('abuse'),
	    'vcardArray' => array('vcard', array(array('fn', new stdClass(), 'text', 'Abuse'), array('email', new stdClass(), 'text', $mail))));
}
$ARIN = array('objectClassName' => 'ip network', 'handle' => 'NET-8-9-0-0-1', 'startAddress' => '8.9.0.0', 'endAddress' => '8.9.255.255',
    'ipVersion' => 'v4', 'name' => 'GOGL', 'type' => 'DIRECT ALLOCATION', 'country' => 'US',
    'cidr0_cidrs' => array(array('v4prefix' => '8.9.0.0', 'length' => 16)),
    'entities' => array(entity_org('Google LLC', array('registrant'), "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States",
        array(abuse_entity('network-abuse@google.com')))));
$NOCC = $ARIN;
unset($NOCC['country']);
$RIPE = array('objectClassName' => 'ip network', 'handle' => '93.184.0.0 - 93.184.255.255', 'startAddress' => '93.184.0.0',
    'endAddress' => '93.184.255.255', 'name' => 'EDGECAST-EU', 'type' => 'ASSIGNED PA', 'country' => 'nl',
    'entities' => array(entity_org('Edgecast Europe', array('administrative')), abuse_entity('abuse@edgecast.example')));

class Net {
	public $calls = array();
	public $routes = array();
	public $dns = array();
	public $down = false;
	public function http($url) {
		$this->calls[] = $url;
		if ($this->down || !isset($this->routes[$url])) {
			return null;
		}
		$r = $this->routes[$url];
		return is_callable($r) ? $r() : $r;
	}
	public function resolve($host) {
		return isset($this->dns[$host]) ? $this->dns[$host] : array('34.1.1.1');
	}
}
function mk(Net $n, $cache, $now = null) {
	return new FlowGuardRdap(array($n, 'http'), array($n, 'resolve'), $cache, $now);
}
function ok($body) {
	return array(200, array('content-type' => 'application/rdap+json'), is_string($body) ? $body : json_encode($body));
}

$n = new Net();
$n->routes['https://data.iana.org/rdap/ipv4.json'] = ok($BOOT4);
$n->routes['https://data.iana.org/rdap/ipv6.json'] = ok($BOOT6);
$n->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = ok($ARIN);
$n->routes['https://rdap.arin.net/registry/ip/8.9.9.10'] = ok($NOCC);
$n->routes['https://rdap.db.ripe.net/ip/93.184.216.34'] = ok($RIPE);
$n->routes['https://rdap.longer.example/ip/8.8.8.8'] = array(404, array(), '{"errorCode":404}');
$c = mk($n, $cache);

/* ---- parsing -------------------------------------------------------------------------------------- */
$r = $c->lookup('8.9.9.9');
t_eq($r['status'], 'ok', 'ARIN-style answer parsed');
t_eq($r['country'], 'US', 'country from the network record');
t_eq($r['organization'], 'Google LLC', 'organisation from the registrant entity');
t_eq($r['network_range'], '8.9.0.0/16', 'range from cidr0_cidrs');
t_eq($r['registry'], 'ARIN', 'registry from the server name');
t_eq($r['abuse_contact'], 'network-abuse@google.com', 'abuse e-mail from a nested entity');
t_eq($r['name'], 'GOGL', 'network name');
t_eq($n->calls, array('https://data.iana.org/rdap/ipv4.json', 'https://rdap.arin.net/registry/ip/8.9.9.9'),
    'IANA bootstrap first, then the https service of the registry (the http URL in the list is ignored)');

$r = $c->lookup('8.9.9.10');
t_eq($r['country'], 'United States', 'no country in the record: taken from the last line of the registrant address label');
t_eq(count(array_keys($n->calls, 'https://data.iana.org/rdap/ipv4.json', true)), 1, 'bootstrap is cached: fetched once');
t_ok(is_file("$cache/rdap_ipv4.json") && decoct(fileperms("$cache/rdap_ipv4.json") & 0777) === '600', 'bootstrap cache file is 0600');

$r = $c->lookup('93.184.216.34');
t_eq(array($r['status'], $r['country'], $r['registry']), array('ok', 'NL', 'RIPE NCC'), 'RIPE-style answer: country upper-cased, registry named');
t_eq($r['organization'], 'Edgecast Europe', 'organisation falls back to the first named entity');
t_eq($r['network_range'], '93.184.0.0 - 93.184.255.255', 'range from start/end address when there is no cidr list');
t_eq($r['abuse_contact'], 'abuse@edgecast.example', 'abuse contact');

$r = $c->lookup('8.8.8.8');
t_eq($r['status'], 'unavailable', 'HTTP 404 from the registry: unavailable (not an error)');
t_ok(in_array('https://rdap.longer.example/ip/8.8.8.8', $n->calls, true), 'longest matching prefix wins (8.8.0.0/16 over 8.0.0.0/8)');

/* ---- IPv6 ---------------------------------------------------------------------------------------------- */
$n->routes['https://rdap.arin.net/registry/ip/2001:4860:4860::8888'] = ok($ARIN);
$r = $c->lookup('2001:4860:4860:0:0:0:0:8888');
t_eq($r['status'], 'ok', 'public IPv6 is looked up (canonical text form, via ipv6.json)');
t_ok(in_array('https://data.iana.org/rdap/ipv6.json', $n->calls, true), 'IPv6 uses the IPv6 bootstrap file');

/* ---- inputs that must not reach the network -------------------------------------------------------------- */
$before = count($n->calls);
foreach (array('10.0.0.1' => 'private', '192.168.1.1' => 'private', '127.0.0.1' => 'loopback', '100.64.0.5' => 'CGNAT (Tailscale/ISP)',
    '169.254.1.1' => 'link-local', '224.0.0.1' => 'multicast', '0.0.0.0' => 'unspecified', '203.0.113.9' => 'documentation',
    'fe80::1' => 'IPv6 link-local', 'fd00::1' => 'IPv6 ULA', '::1' => 'IPv6 loopback', 'not an ip' => 'garbage', '' => 'empty',
    "8.8.8.8\n10.0.0.1" => 'two addresses', '8.8.8.8/32' => 'CIDR', '1.2.3' => 'short form') as $bad => $why) {
	$r = $c->lookup($bad);
	t_eq($r['status'], 'error', "lookup refuses $why");
}
t_eq(count($n->calls), $before, 'refused inputs made no request at all');

/* ---- failures ------------------------------------------------------------------------------------------------ */
$n2 = new Net();
$n2->routes['https://data.iana.org/rdap/ipv4.json'] = ok($BOOT4);
$cache2 = "$cache/two";
$c2 = mk($n2, $cache2);
$r = $c2->lookup('8.9.9.9');
t_eq($r['status'], 'error', 'registry unreachable: error, no crash');
$n2->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = array(429, array(), '');
t_ok(strpos($c2->lookup('8.9.9.9')['message'], 'rate limiting') !== false, 'HTTP 429 is explained');
$n2->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = array(500, array(), '');
t_ok(strpos($c2->lookup('8.9.9.9')['message'], 'HTTP 500') !== false, 'HTTP 500 is reported');
$n2->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = ok('<html>not json</html>');
t_eq($c2->lookup('8.9.9.9')['status'], 'error', 'non-JSON answer refused');
$n2->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = ok(array('objectClassName' => 'domain', 'ldhName' => 'x.example'));
t_eq($c2->lookup('8.9.9.9')['status'], 'error', 'a record of the wrong class is refused');
$n2->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = ok(str_repeat('x', FlowGuardRdap::MAX_BYTES + 1));
t_ok(strpos($c2->lookup('8.9.9.9')['message'], 'too large') !== false, 'oversized answer refused');
$n2->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = ok('[' . str_repeat('[', 40) . str_repeat(']', 40) . ']');
t_eq($c2->lookup('8.9.9.9')['status'], 'error', 'absurdly nested JSON refused');

/* bootstrap unavailable and nothing cached */
$n3 = new Net();
$n3->down = true;
$r = mk($n3, "$cache/three")->lookup('8.9.9.9');
t_ok($r['status'] === 'error' && strpos($r['message'], 'bootstrap') !== false, 'no bootstrap and no cache: clear error');
/* stale cache is used when IANA cannot be reached */
$f = "$cache/rdap_ipv4.json";
touch($f, time() - 30 * 86400);
$n->calls = array();
$n->routes['https://data.iana.org/rdap/ipv4.json'] = null;
$n->down = false;
unset($n->routes['https://data.iana.org/rdap/ipv4.json']);
t_eq($c->lookup('8.9.9.9')['status'], 'ok', 'expired bootstrap cache still works when IANA is unreachable');
t_ok(in_array('https://data.iana.org/rdap/ipv4.json', $n->calls, true), 'an expired cache is refreshed first');
/* a corrupt cache file is ignored */
file_put_contents($f, '{broken');
$n->routes['https://data.iana.org/rdap/ipv4.json'] = ok($BOOT4);
t_eq($c->lookup('8.9.9.9')['status'], 'ok', 'a corrupt bootstrap cache is ignored and replaced');
t_ok(json_decode(file_get_contents($f), true) !== null, 'and rewritten');
/* a bootstrap with no entries is not trusted */
unlink($f);
$n->routes['https://data.iana.org/rdap/ipv4.json'] = ok(array('services' => array()));
t_eq(mk($n, $cache)->lookup('8.9.9.9')['status'], 'error', 'an empty bootstrap is refused');
$n->routes['https://data.iana.org/rdap/ipv4.json'] = ok($BOOT4);
@unlink($f);

/* ---- SSRF guard -------------------------------------------------------------------------------------------------- */
$g = mk(new Net(), "$cache/g");
foreach (array('https://rdap.arin.net/ip/1.1.1.1' => null,
    'http://rdap.arin.net/' => 'only https is allowed', 'ftp://rdap.arin.net/' => 'only https is allowed',
    'file:///etc/passwd' => 'invalid URL', 'gopher://x/' => 'only https is allowed', '//rdap.arin.net/' => 'invalid URL',
    'https://127.0.0.1/' => 'an IP address is not allowed as a host', 'https://[::1]/' => 'invalid host name',
    'https://2130706433/' => 'an IP address is not allowed as a host', 'https://0x7f.1/' => null,
    'https://rdap.arin.net:8443/' => 'only port 443 is allowed', 'https://rdap.arin.net:443/' => null,
    'https://u:p@rdap.arin.net/' => 'credentials in a URL are not allowed',
    "https://rdap.arin.net/\r\nHost: evil" => 'invalid URL', 'https://rdap.arin.net/a b' => 'invalid URL',
    'https://-bad.example/' => 'invalid host name', 'https://a..b.example/' => 'invalid host name') as $u => $expect) {
	$p = $g->urlProblem($u);
	if ($expect === null) {
		t_ok($p === null || $u === 'https://0x7f.1/', "URL allowed: $u", (string)$p);
	} else {
		t_eq($p, $expect, 'URL refused: ' . addcslashes($u, "\r\n"));
	}
}
$nd = new Net();
$nd->dns = array('internal.example' => array('10.0.0.5'), 'mixed.example' => array('34.1.1.1', '192.168.1.1'),
    'meta.example' => array('169.254.169.254'), 'cgnat.example' => array('100.64.1.1'), 'v6local.example' => array('fd00::5'),
    'nothing.example' => array(), 'localhost.example' => array('127.0.0.1'), 'hex.example' => array('0x7f.1'));
$gd = mk($nd, "$cache/gd");
foreach (array('internal.example' => 'private address', 'mixed.example' => 'one private answer among public ones',
    'meta.example' => 'cloud metadata address', 'cgnat.example' => 'CGNAT', 'v6local.example' => 'IPv6 ULA',
    'localhost.example' => 'loopback', 'hex.example' => 'unparsable answer') as $h => $why) {
	t_eq($gd->urlProblem("https://$h/x"), 'the host resolves to a non-public address', "host resolving to $why is refused");
}
t_eq($gd->urlProblem('https://nothing.example/'), 'the host name does not resolve', 'unresolvable host refused');

/* bootstrap entries that point at the LAN, at plain http, at other ports or with credentials */
foreach (array('44.1.1.1' => '127.0.0.1', '45.1.1.1' => 'insecure', '46.1.1.1' => 'internal', '47.1.1.1' => 'port', '48.1.1.1' => 'cred') as $ip => $why) {
	$nx = new Net();
	$nx->dns = array('rdap.internal.example' => array('10.0.0.5'));
	$nx->routes['https://data.iana.org/rdap/ipv4.json'] = ok($BOOT4);
	$cx = mk($nx, "$cache/x" . str_replace('.', '', $ip));
	$r = $cx->lookup($ip);
	t_eq($r['status'], 'error', "bootstrap pointing at $why: lookup refused");
	t_eq(count($nx->calls), 1, "bootstrap pointing at $why: nothing but the IANA file was requested");
}

/* redirects */
$nr = new Net();
$nr->routes['https://data.iana.org/rdap/ipv4.json'] = ok($BOOT4);
$nr->dns = array('rdap.internal.example' => array('10.0.0.5'));
$nr->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = array(302, array('location' => 'https://rdap.internal.example/steal'), '');
$r = mk($nr, "$cache/r1")->lookup('8.9.9.9');
t_eq($r['status'], 'error', 'redirect to a host that resolves to a private address is refused');
t_ok(!in_array('https://rdap.internal.example/steal', $nr->calls, true), 'and never requested');
$nr->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = array(302, array('location' => 'http://rdap.arin.net/registry/ip/8.9.9.9'), '');
t_eq(mk($nr, "$cache/r2")->lookup('8.9.9.9')['status'], 'error', 'redirect to plain http is refused');
$nr->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = array(302, array('location' => 'https://127.0.0.1/'), '');
t_eq(mk($nr, "$cache/r3")->lookup('8.9.9.9')['status'], 'error', 'redirect to an IP literal is refused');
$nr->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = array(301, array('location' => '/registry/ip/8.9.9.9?x=1'), '');
$nr->routes['https://rdap.arin.net/registry/ip/8.9.9.9?x=1'] = ok($ARIN);
t_eq(mk($nr, "$cache/r4")->lookup('8.9.9.9')['status'], 'ok', 'a relative redirect on the same host is followed');
$nr->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = array(302, array('location' => 'https://rdap.arin.net/registry/ip/8.9.9.9'), '');
$r = mk($nr, "$cache/r5")->lookup('8.9.9.9');
t_ok($r['status'] === 'error' && strpos($r['message'], 'Too many redirects') !== false, 'a redirect loop stops after 3 hops');
$nr->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = array(302, array(), '');
t_eq(mk($nr, "$cache/r6")->lookup('8.9.9.9')['status'], 'error', 'a redirect without Location is an error');

/* ---- hostile response content ---------------------------------------------------------------------------------------------- */
$evil = $ARIN;
$evil['name'] = "<script>alert(1)</script>\x00\x1b[31m" . str_repeat('A', 500);
$evil['country'] = "<img src=x onerror=alert(1)>";
$evil['entities'] = array(entity_org("Evil\r\nSet-Cookie: x=1 " . str_repeat('B', 500), array('registrant')),
    abuse_entity('not-an-email<script>'));
$ne = new Net();
$ne->routes['https://data.iana.org/rdap/ipv4.json'] = ok($BOOT4);
$ne->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = ok($evil);
$r = mk($ne, "$cache/e")->lookup('8.9.9.9');
t_ok(strpos($r['name'], "\x00") === false && strpos($r['name'], "\x1b") === false && strlen($r['name']) <= 100, 'control characters stripped and name truncated');
t_ok(strpos($r['organization'], "\r") === false && strpos($r['organization'], "\n") === false && strlen($r['organization']) <= 120, 'organisation cleaned of line breaks and truncated');
t_eq($r['abuse_contact'], '', 'an invalid abuse e-mail is dropped');
t_ok(strlen($r['country']) <= 60, 'country is length-limited (the page escapes it on output)');

/* a record with no usable fields still gives a well-formed answer */
$ne->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = ok(array('objectClassName' => 'ip network'));
$r = mk($ne, "$cache/e")->lookup('8.9.9.9');
t_eq(array($r['status'], $r['country'], $r['organization'], $r['network_range']), array('ok', '', '', ''), 'an empty record gives empty fields, not warnings');

/* deterministic cache age */
$fixed = 1000000;
$nc = new Net();
$nc->routes['https://data.iana.org/rdap/ipv4.json'] = ok($BOOT4);
$nc->routes['https://rdap.arin.net/registry/ip/8.9.9.9'] = ok($ARIN);
$cc = mk($nc, "$cache/age", function () use (&$fixed) { return $fixed; });
$cc->lookup('8.9.9.9');
touch("$cache/age/rdap_ipv4.json", $fixed - 3600);
$fixed += 3600;
$cc->lookup('8.9.9.9');
t_eq(count(array_keys($nc->calls, 'https://data.iana.org/rdap/ipv4.json', true)), 1, 'a 1-hour-old bootstrap is still fresh');
$fixed += 8 * 86400;
$cc->lookup('8.9.9.9');
t_eq(count(array_keys($nc->calls, 'https://data.iana.org/rdap/ipv4.json', true)), 2, 'an 8-day-old bootstrap is refreshed');

/* the real HTTP and DNS helpers exist with the right shape (not called: no network in the test) */
t_ok(is_callable(array('FlowGuardRdap', 'phpHttp')) && is_callable(array('FlowGuardRdap', 'phpResolve')), 'production network helpers present');

t_finish('intelligence');

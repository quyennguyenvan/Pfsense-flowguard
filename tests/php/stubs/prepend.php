<?php
/* auto_prepend for page tests: request data comes from the FG_REQ environment variable */
$req = json_decode((string)getenv('FG_REQ'), true);
if (is_array($req)) {
	$_GET = isset($req['get']) ? $req['get'] : array();
	$_POST = isset($req['post']) ? $req['post'] : array();
	$_REQUEST = array_merge($_GET, $_POST);
	$_SERVER['REQUEST_METHOD'] = isset($req['method']) ? $req['method'] : 'GET';
}
/* the "administrator": 9.9.9.9 is public on purpose, to test that your own address cannot be blocked */
$_SERVER['REMOTE_ADDR'] = '9.9.9.9';
$_SESSION = array('Username' => 'admin');
/* fake pfctl and a temporary lock file instead of /sbin/pfctl and /var/run */
define('FLOWGUARD_PFCTL', '/usr/local/bin/php ' . __DIR__ . '/fake_pfctl');
define('FLOWGUARD_FIREWALL_LOCK', '/tmp/fg-test-firewall.lock');
/* GeoIP database, AbuseIPDB key and helper-process files live in a temporary directory; daemon(8) is faked */
@mkdir('/tmp/fgp', 0700, true);
define('FLOWGUARD_GEO_FILE', '/tmp/fgp/geoip.db');
define('FLOWGUARD_ABUSE_KEY_FILE', '/tmp/fgp/abuseipdb.key');
define('FLOWGUARD_JOB_DIR', '/tmp/fgp');
define('FLOWGUARD_DAEMON_BIN', __DIR__ . '/fake_daemon');
define('FLOWGUARD_PHP_CLI', '/usr/local/bin/php');
require_once __DIR__ . '/pfsense_fake.php';
fake_config_load('/tmp/fg_fake_config.json');
$GLOBALS['FAKE']['allowed'] = getenv('FG_DENY') ? false : true;
$GLOBALS['FAKE']['write_fail'] = (bool)getenv('FG_WRITE_FAIL');
/* two interfaces so the block rules have somewhere to go; private addresses */
$GLOBALS['FAKE']['ifdescr'] = array('lan' => 'LAN', 'wan' => 'WAN_FPT');
$GLOBALS['FAKE']['ifinfo'] = array('lan' => array('real' => 're0', 'ipv4' => '192.168.50.254', 'subnet4' => '24'),
    'wan' => array('real' => 'igb1', 'ipv4' => '192.168.1.17', 'subnet4' => '24'));
$user_settings = array();

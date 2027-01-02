<?php

// Add or remove one name in System > Settings > Administration > Alternate Hostnames (ADR-058).
//   php afw-web-name.php add|remove NAME
// The firewall's pages refuse a login that comes from an address they do not know (HTTP referer
// check). This names one more address and leaves the check on for every other one. Saved through
// OPNsense's own configuration class, which keeps a backup of the previous version.

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Core\Config;

[, $action, $name] = array_pad($argv, 3, '');
if (!in_array($action, ['add', 'remove'], true) || !preg_match('/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/', $name)) {
    fwrite(STDERR, "usage: afw-web-name.php add|remove NAME\n");
    exit(2);
}
$config = Config::getInstance();
$config->lock();
$webgui = $config->object()->system->webgui;
$before = preg_split('/\s+/', (string)$webgui->althostnames, -1, PREG_SPLIT_NO_EMPTY);
$after = array_values(array_diff($before, [$name]));
if ($action === 'add') {
    $after[] = $name;
}
if ($after !== $before) {
    $webgui->althostnames = implode(' ', $after);
    $config->save(['description' => "AFW: alternate hostname $action $name"]);
}
echo 'AFWNAMES=[' . implode(' ', $after) . "]\n";
// Never turned off by this script; reported so that a change made elsewhere is noticed.
echo 'AFWCHECK=' . (isset($webgui->nohttpreferercheck) ? 'off' : 'on') . "\n";

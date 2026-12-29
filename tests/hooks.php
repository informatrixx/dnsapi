<?php
	require_once __DIR__ . '/run.php';
	function hookProcess(string $file, array $environment, array $arguments = array()): array {
		$process = proc_open(array_merge(array(PHP_BINARY, '-d', 'error_reporting=E_ALL', '-d', 'auto_prepend_file=' . __DIR__ . '/hook-fixture.php', __DIR__ . '/../' . $file), $arguments), array(0 => array('file', '/dev/null', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, null, $environment);
		$output = stream_get_contents($pipes[1]);
		$error = stream_get_contents($pipes[2]);
		fclose($pipes[1]); fclose($pipes[2]);
		return array('exit' => proc_close($process), 'output' => trim($output), 'error' => $error);
	}
	$directory = sys_get_temp_dir() . '/dnsapi-hooks-' . bin2hex(random_bytes(8));
	mkdir($directory, 0700);
	$environment = array('PATH' => getenv('PATH'), 'DNSAPI_CONFIG_FILE' => $directory . '/config.json', 'DNSAPI_JOURNAL_FILE' => $directory . '/journal.json', 'DNSAPI_FIXTURE_STATE' => $directory . '/records.json', 'DNSAPI_RUN_ID' => 'fixture-run', 'CERTBOT_DOMAIN' => 'example.test', 'CERTBOT_VALIDATION' => 'first-token', 'CERTBOT_REMAINING_CHALLENGES' => '1');
	file_put_contents($environment['DNSAPI_CONFIG_FILE'], json_encode(array('API' => array('HetznerCloud' => array('recordsURL' => 'https://api.hetzner.cloud/v1/zones', 'APIToken' => 'fixture-secret')), 'domains' => array('example.test' => array('zoneID' => '1', 'API' => 'HetznerCloud')), 'certbot' => array('propagation_timeout_seconds' => 1, 'debug' => true))));
	try {
		$first = hookProcess('certbot-dnsapi-authenticator.php', $environment);
		check($first['exit'] === 0 && preg_match('/^[a-f0-9]{32}$/D', $first['output']) === 1, 'first hook writes only operation ID');
		check(!str_contains($first['error'], 'PROPAGATION') && !str_contains($first['error'], 'PREFLIGHT'), 'batch first hook does not perform DNS checks');
		$other = hookProcess('certbot-dnsapi-authenticator.php', array_replace($environment, array('DNSAPI_RUN_ID' => 'other-run')));
		check($other['exit'] === 1 && str_contains($other['error'], 'CHALLENGE_OWNED_BY_OTHER_RUN'), 'concurrent order rejected');
		$secondEnv = array_replace($environment, array('CERTBOT_VALIDATION' => 'second-token', 'CERTBOT_REMAINING_CHALLENGES' => '0'));
		$second = hookProcess('certbot-dnsapi-authenticator.php', $secondEnv);
		check($second['exit'] === 0 && substr_count($second['error'], '"event":"PROPAGATION"') === 8, 'apex/wildcard same name both checked in final hook');
		check(!str_contains($second['error'], 'first-token') && !str_contains($second['error'], 'second-token') && !str_contains($second['error'], 'fixture-secret'), 'hook logs redact values and credentials');
		$cleanup = hookProcess('certbot-dnsapi-cleanup.php', array_replace($environment, array('CERTBOT_AUTH_OUTPUT' => $first['output'])));
		check($cleanup['exit'] === 0 && count(json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true)) === 1, 'cleanup preserves simultaneous second challenge');
		$cleanup = hookProcess('certbot-dnsapi-cleanup.php', array_replace($environment, array('CERTBOT_AUTH_OUTPUT' => $first['output'])));
		check($cleanup['exit'] === 0, 'hook cleanup repeat succeeds');
		$failed = hookProcess('certbot-dnsapi-cleanup.php', array_replace($secondEnv, array('CERTBOT_AUTH_OUTPUT' => $second['output'], 'DNSAPI_FIXTURE_FAILURE' => 'read')));
		$journal = json_decode(file_get_contents($environment['DNSAPI_JOURNAL_FILE']), true);
		check($failed['exit'] === 1 && isset($journal['journal'][$second['output']]), 'cleanup read failure retains entry');
		$cleanup = hookProcess('certbot-dnsapi-cleanup.php', array_replace($secondEnv, array('CERTBOT_AUTH_OUTPUT' => $second['output'])));
		check($cleanup['exit'] === 0, 'cleanup retry succeeds');
		$trace = $directory . '/dns-trace';
		$batchEnv = array_replace($environment, array('DNSAPI_FIXTURE_TRACE' => $trace));
		$batch = array();
		foreach(array('first', 'second', 'third') as $index => $label) {
			$env = array_replace($batchEnv, array('CERTBOT_DOMAIN' => $label . '.example.test', 'CERTBOT_VALIDATION' => $label . '-token', 'CERTBOT_REMAINING_CHALLENGES' => (string)(2 - $index)));
			$batch[] = array($env, hookProcess('certbot-dnsapi-authenticator.php', $env));
			check(end($batch)[1]['exit'] === 0, 'batch challenge succeeds: ' . $label);
			if($index < 2) check(!str_contains(file_get_contents($trace), 'query ') && count(json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true)) === $index + 1, 'no DNS checks before all challenges are created');
		}
		check(str_contains(file_get_contents($trace), 'query ') && count(json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true)) === 3, 'final hook checks all created challenges');
		foreach($batch as [$env, $auth]) check(hookProcess('certbot-dnsapi-cleanup.php', array_replace($env, array('CERTBOT_AUTH_OUTPUT' => $auth['output'])))['exit'] === 0, 'batch challenge cleanup');
		$first = hookProcess('certbot-dnsapi-authenticator.php', $environment);
		$failed = hookProcess('certbot-dnsapi-authenticator.php', array_replace($secondEnv, array('DNSAPI_FIXTURE_FAILURE' => 'preflight-refused')));
		check($first['exit'] === 0 && $failed['exit'] === 1 && str_contains($failed['error'], 'CHALLENGE_AUTHORITY_UNCONFIRMED'), 'final preflight failure rejects the batch');
		check(!json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true) && !json_decode(file_get_contents($environment['DNSAPI_JOURNAL_FILE']), true)['journal'], 'final preflight failure cleans every owned challenge');

		$multiZoneEnv = array_replace($environment, array(
			'DNSAPI_CONFIG_FILE' => $directory . '/multizone-config.json',
			'DNSAPI_JOURNAL_FILE' => $directory . '/multizone-journal.json',
			'DNSAPI_FIXTURE_STATE' => $directory . '/multizone-records',
			'DNSAPI_FIXTURE_TRACE' => $directory . '/multizone-trace',
			'DNSAPI_FIXTURE_ZONE_IPS' => json_encode(array('example.test' => '192.0.2.53', 'other.test' => '192.0.2.54')),
			'DNSAPI_FIXTURE_REFUSED_NAME' => '_acme-challenge.other.test.',
		));
		$multiZoneConfig = json_decode(file_get_contents($environment['DNSAPI_CONFIG_FILE']), true);
		$multiZoneConfig['certbot']['propagation_timeout_seconds'] = 5;
		$multiZoneConfig['domains']['other.test'] = array('zoneID' => 'other.test', 'API' => 'Netcup');
		$multiZoneConfig['API']['Netcup'] = array('endpointURL' => 'https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON', 'KundenNR' => 'fixture', 'APIKey' => 'fixture', 'APIPass' => 'fixture');
		file_put_contents($multiZoneEnv['DNSAPI_CONFIG_FILE'], json_encode($multiZoneConfig));
		$zoneAPath = $multiZoneEnv['DNSAPI_FIXTURE_STATE'] . '.example.test';
		$zoneBPath = $multiZoneEnv['DNSAPI_FIXTURE_STATE'] . '.other.test';
		$foreignA = array('foreign' => array('id' => 'foreign', 'name' => '_acme-challenge.example.test.', 'type' => 'TXT', 'value' => 'foreign-a'));
		$foreignB = array('foreign' => array('id' => 'foreign', 'name' => '_acme-challenge.other.test.', 'type' => 'TXT', 'value' => 'foreign-b'));
		$readFixture = fn($path) => json_decode(file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
		foreach(array('', 'example.test', 'other.test') as $failedZone) {
			file_put_contents($zoneAPath, json_encode($foreignA));
			file_put_contents($zoneBPath, json_encode($foreignB));
			file_put_contents($multiZoneEnv['DNSAPI_FIXTURE_TRACE'], '');
			$first = hookProcess('certbot-dnsapi-authenticator.php', $multiZoneEnv);
			$last = hookProcess('certbot-dnsapi-authenticator.php', array_replace($multiZoneEnv, array(
				'CERTBOT_DOMAIN' => 'other.test', 'CERTBOT_VALIDATION' => 'second-token',
				'CERTBOT_REMAINING_CHALLENGES' => '0', 'DNSAPI_FIXTURE_DELETE_FAILURE_ZONE' => $failedZone,
			)));
			check($first['exit'] === 0 && $last['exit'] === 1 && str_contains($last['error'], 'CHALLENGE_AUTHORITY_UNCONFIRMED'), 'second-zone refusal aborts the strict batch');
			$events = file($multiZoneEnv['DNSAPI_FIXTURE_TRACE'], FILE_IGNORE_NEW_LINES);
			check($events === array(
				'create _acme-challenge.example.test.',
				'create _acme-challenge.other.test.',
				'query NS example.test. @1.1.1.1',
				'query A ns.example.test. @1.1.1.1',
				'query AAAA ns.example.test. @1.1.1.1',
				'query TXT _acme-challenge.example.test. @192.0.2.53',
				'query NS other.test. @1.1.1.1',
				'query A ns.other.test. @1.1.1.1',
				'query AAAA ns.other.test. @1.1.1.1',
				'query TXT _acme-challenge.other.test. @192.0.2.54',
			), 'both writes precede DNS checks and preflight uses each zone authoritative IP');
			$pending = $readFixture($multiZoneEnv['DNSAPI_JOURNAL_FILE'])['journal'];
			$zoneARecords = $readFixture($zoneAPath);
			$zoneBRecords = $readFixture($zoneBPath);
			if($failedZone === '') {
				check($zoneARecords === $foreignA && $zoneBRecords === $foreignB && !$pending, 'batch cleanup removes only owned TXT in both zones');
				continue;
			}
			$operation = $failedZone === 'example.test' ? $first['output'] : $last['output'];
			$token = $failedZone === 'example.test' ? 'first-token' : 'second-token';
			$provider = $failedZone === 'example.test' ? 'HetznerCloud:1' : 'Netcup:other.test';
			check(array_keys($pending) === array($operation) && ($pending[$operation]['zone'] ?? null) === $failedZone
				&& $pending[$operation]['provider_key'] === $provider && $pending[$operation]['record']['value'] === $token
				&& $pending[$operation]['cleanup_failed'] === true, 'only the failed provider operation remains recoverable');
			$failedRecords = $failedZone === 'example.test' ? $zoneARecords : $zoneBRecords;
			check(count($failedRecords) === 2 && ($failedRecords[hash('sha256', $token)]['value'] ?? null) === $token
				&& $zoneARecords['foreign'] === $foreignA['foreign'] && $zoneBRecords['foreign'] === $foreignB['foreign']
				&& ($failedZone === 'example.test' ? $zoneBRecords === $foreignB : $zoneARecords === $foreignA), 'cleanup failure leaves only the pending owned TXT and preserves both foreign records');
			$recover = hookProcess('dnsapi-recovery.php', $multiZoneEnv, array('--run=' . $pending[$operation]['run'], '--apply'));
			check($recover['exit'] === 0 && !$readFixture($multiZoneEnv['DNSAPI_JOURNAL_FILE'])['journal']
				&& $readFixture($zoneAPath) === $foreignA && $readFixture($zoneBPath) === $foreignB, 'recovery removes the remaining owned TXT without touching either foreign value');
		}

		$crash = hookProcess('certbot-dnsapi-authenticator.php', array_replace($environment, array('CERTBOT_REMAINING_CHALLENGES' => '0', 'DNSAPI_FIXTURE_FAILURE' => 'crash')));
		$journal = json_decode(file_get_contents($environment['DNSAPI_JOURNAL_FILE']), true);
		$entry = reset($journal['journal']);
		check($crash['exit'] === 70 && $entry['phase'] === 'prepared', 'crash after API write retains intent');
		$plan = hookProcess('dnsapi-recovery.php', $environment, array('--run=' . $entry['run']));
		check($plan['exit'] === 0 && count(json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true)) === 1, 'recovery plan does not delete');
		$recover = hookProcess('dnsapi-recovery.php', $environment, array('--run=' . $entry['run'], '--apply'));
		check($recover['exit'] === 0 && !json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true), 'recovery removes exact intent after crash');
		$first = hookProcess('certbot-dnsapi-authenticator.php', $environment);
		$originalJournal = file_get_contents($environment['DNSAPI_JOURNAL_FILE']);
		$originalRecords = file_get_contents($environment['DNSAPI_FIXTURE_STATE']);
		$batchJournal = json_decode($originalJournal, true);
		$batchJournal['journal'] = array();
		file_put_contents($environment['DNSAPI_JOURNAL_FILE'], json_encode($batchJournal));
		$missing = hookProcess('certbot-dnsapi-authenticator.php', $secondEnv);
		check($missing['exit'] === 1 && str_contains($missing['error'], 'CHALLENGE_BATCH_INCOMPLETE') && file_get_contents($environment['DNSAPI_FIXTURE_STATE']) === $originalRecords, 'missing earlier challenge cannot produce successful final verification or a new write');
		file_put_contents($environment['DNSAPI_JOURNAL_FILE'], $originalJournal);
		$batchJournal = json_decode($originalJournal, true);
		$entry = reset($batchJournal['journal']);
		$typo = hookProcess('dnsapi-recovery.php', $environment, array('--run=' . $entry['run'], '--apply', '--dry-run'));
		check($typo['exit'] === 1 && file_get_contents($environment['DNSAPI_FIXTURE_STATE']) === $originalRecords && file_get_contents($environment['DNSAPI_JOURNAL_FILE']) === $originalJournal, 'unknown recovery option fails before journal or provider writes');
		$recover = hookProcess('dnsapi-recovery.php', $environment, array('--run=' . $entry['run'], '--apply'));
		check($recover['exit'] === 0, 'recover intact batch after incomplete-state test');
		foreach(array(600, null) as $ttl) {
			$foreign = array('foreign' => array('id' => '_acme-challenge/TXT', 'name' => '_acme-challenge', 'type' => 'TXT', 'ttl' => $ttl, 'records' => array(array('value' => '"foreign-token"'))));
			file_put_contents($environment['DNSAPI_FIXTURE_STATE'], json_encode($foreign));
			$auth = hookProcess('certbot-dnsapi-authenticator.php', array_replace($environment, array('CERTBOT_REMAINING_CHALLENGES' => '0')));
			check($auth['exit'] === 0, 'hook preserves existing or inherited RRSet TTL: ' . $auth['error']);
			$cleanup = hookProcess('certbot-dnsapi-cleanup.php', array_replace($environment, array('CERTBOT_AUTH_OUTPUT' => $auth['output'])));
			check($cleanup['exit'] === 0 && json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true) === $foreign, 'TTL regression cleanup preserves foreign RRSet');
		}
		file_put_contents($environment['DNSAPI_FIXTURE_STATE'], '[]');
		foreach(array('after-write', 'after-write-pending') as $failure) {
			$failed = hookProcess('certbot-dnsapi-authenticator.php', array_replace($environment, array('CERTBOT_REMAINING_CHALLENGES' => '0', 'DNSAPI_FIXTURE_FAILURE' => $failure)));
			$journal = json_decode(file_get_contents($environment['DNSAPI_JOURNAL_FILE']), true);
			check($failed['exit'] === 1 && str_contains($failed['error'], 'PROVIDER_RESPONSE_INVALID'), 'provider write followed by response error never passes');
			if($failure === 'after-write') check(!$journal['journal'] && !json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true), 'post-write error reconciles and cleans its exact value');
			else {
				$entry = reset($journal['journal']);
				check($entry['phase'] === 'prepared' && $entry['cleanup_failed'] === true, 'failed reconciliation retains prepared intent');
				$recover = hookProcess('dnsapi-recovery.php', $environment, array('--run=' . $entry['run'], '--apply'));
				check($recover['exit'] === 0 && !json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true), 'later recovery reconciles the retained intent');
			}
		}
		$config = json_decode(file_get_contents($environment['DNSAPI_CONFIG_FILE']), true);
		$config['certbot']['propagation_mode'] = 'recursive';
		file_put_contents($environment['DNSAPI_CONFIG_FILE'], json_encode($config));
		$recursiveEnv = array_replace($environment, array('DNSAPI_FIXTURE_FAILURE' => 'authority'));
		$first = hookProcess('certbot-dnsapi-authenticator.php', $recursiveEnv);
		$second = hookProcess('certbot-dnsapi-authenticator.php', array_replace($recursiveEnv, array('CERTBOT_VALIDATION' => 'second-token', 'CERTBOT_REMAINING_CHALLENGES' => '0')));
		check($first['exit'] === 0 && $second['exit'] === 0 && substr_count($second['error'], '"event":"PROPAGATION"') === 6, 'recursive batch succeeds without discovery or authority access');
		$doctor = hookProcess('dnsapi-doctor.php', $recursiveEnv, array('--domain=example.test', '--authorities'));
		check($doctor['exit'] === 0 && str_contains($doctor['error'], 'OPTIONAL_AUTHORITY_DIAGNOSIS_FAILED'), 'optional doctor authority error does not block recursive mode');
		$cleanup = hookProcess('certbot-dnsapi-cleanup.php', array_replace($environment, array('CERTBOT_AUTH_OUTPUT' => $first['output'])));
		check($cleanup['exit'] === 0, 'recursive first challenge cleanup');
		$cleanup = hookProcess('certbot-dnsapi-cleanup.php', array_replace($secondEnv, array('CERTBOT_AUTH_OUTPUT' => $second['output'])));
		check($cleanup['exit'] === 0, 'recursive second challenge cleanup');
		$quietConfig = $config;
		unset($quietConfig['certbot']['debug']);
		$quietConfig['certbot']['propagation_timeout_seconds'] = 4;
		$quietConfig['certbot']['poll_interval_seconds'] = 1;
		foreach(array('strict', 'recursive') as $mode) {
			$quietConfig['certbot']['propagation_mode'] = $mode;
			file_put_contents($environment['DNSAPI_CONFIG_FILE'], json_encode($quietConfig));
			$quietEnv = array_replace($environment, array('CERTBOT_REMAINING_CHALLENGES' => '0', 'DNSAPI_FIXTURE_FAILURE' => $mode === 'recursive' ? 'dns-delayed' : ''));
			$start = hrtime(true);
			$quiet = hookProcess('certbot-dnsapi-authenticator.php', $quietEnv);
			check($quiet['exit'] === 0 && $quiet['error'] === '' && preg_match('/^[a-f0-9]{32}$/D', $quiet['output']) === 1, 'successful default hook has only operation ID, including delayed propagation: ' . $mode);
			if($mode === 'recursive') check((hrtime(true) - $start) / 1e9 >= 1, 'quiet logging still waits for missing resolver values');
			$cleanup = hookProcess('certbot-dnsapi-cleanup.php', array_replace($environment, array('CERTBOT_AUTH_OUTPUT' => $quiet['output'])));
			check($cleanup['exit'] === 0 && !json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true), 'quiet operation ID remains compatible with exact cleanup');
		}
		$quietConfig['certbot']['propagation_mode'] = 'strict';
		file_put_contents($environment['DNSAPI_CONFIG_FILE'], json_encode($quietConfig));
		$refused = hookProcess('certbot-dnsapi-authenticator.php', array_replace($quietEnv, array('DNSAPI_FIXTURE_FAILURE' => 'preflight-refused')));
		check($refused['exit'] === 1 && str_contains($refused['error'], 'CHALLENGE_AUTHORITY_UNCONFIRMED') && str_contains($refused['error'], '"event":"PREFLIGHT"') && str_contains($refused['error'], '"error":"REFUSED"'), 'default preflight failure retains actionable authority diagnostics');
		check(!json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true), 'preflight diagnostic failure cleans the created challenge');
		$quietConfig['certbot']['propagation_mode'] = 'recursive';
		$quietConfig['certbot']['debug'] = true;
		file_put_contents($environment['DNSAPI_CONFIG_FILE'], json_encode($quietConfig));
		$debug = hookProcess('certbot-dnsapi-authenticator.php', $quietEnv);
		check($debug['exit'] === 0 && substr_count($debug['error'], '"event":"PROPAGATION"') === 6 && str_contains($debug['error'], '"error":"NXDOMAIN"') && str_contains($debug['error'], '"matched":true'), 'debug mode retains pending and successful resolver diagnostics');
		check(!str_contains($debug['error'], 'first-token') && !str_contains($debug['error'], 'fixture-secret'), 'debug mode never exposes challenge values or credentials');
		$cleanup = hookProcess('certbot-dnsapi-cleanup.php', array_replace($environment, array('CERTBOT_AUTH_OUTPUT' => $debug['output'])));
		check($cleanup['exit'] === 0, 'debug output does not contaminate cleanup operation ID');
		$invalidConfig = $config;
		$invalidConfig['certbot']['propagation_mode'] = 'automatic';
		file_put_contents($environment['DNSAPI_CONFIG_FILE'], json_encode($invalidConfig));
		$invalid = hookProcess('certbot-dnsapi-authenticator.php', $environment);
		check($invalid['exit'] === 1 && str_contains($invalid['error'], 'CONFIG_PROPAGATION_MODE_INVALID') && !json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true), 'invalid mode blocks hook before DNS mutation');
		$config['certbot']['debug'] = false;
		file_put_contents($environment['DNSAPI_CONFIG_FILE'], json_encode($config));
		$start = hrtime(true);
		$timeout = hookProcess('certbot-dnsapi-authenticator.php', array_replace($environment, array('CERTBOT_REMAINING_CHALLENGES' => '0', 'DNSAPI_FIXTURE_FAILURE' => 'dns')));
		check($timeout['exit'] === 1 && str_contains($timeout['error'], 'PROPAGATION_TIMEOUT') && (hrtime(true) - $start) / 1e9 >= 0.9 && (hrtime(true) - $start) / 1e9 < 2, 'hook deadline includes polling sleep: ' . $timeout['error']);
		check(substr_count($timeout['error'], '"event":"PROPAGATION"') === 3 && str_contains($timeout['error'], '"error":"NODATA"') && !str_contains($timeout['error'], 'first-token') && !str_contains($timeout['error'], 'fixture-secret'), 'default timeout flushes bounded redacted diagnostics before the error');
		check(!json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true) && !json_decode(file_get_contents($environment['DNSAPI_JOURNAL_FILE']), true)['journal'], 'propagation failure automatically cleans own values');
		file_put_contents($environment['DNSAPI_JOURNAL_FILE'], '{broken');
		$corrupt = hookProcess('certbot-dnsapi-authenticator.php', $environment);
		check($corrupt['exit'] === 1 && file_get_contents($environment['DNSAPI_JOURNAL_FILE']) === '{broken' && !json_decode(file_get_contents($environment['DNSAPI_FIXTURE_STATE']), true), 'broken journal blocks hook before DNS mutation');
	} finally {
		foreach(glob($directory . '/*') as $file) unlink($file);
		rmdir($directory);
	}
	echo "OK: $count total checks including hook subprocesses on PHP " . PHP_VERSION . PHP_EOL;

<?php
	// Loaded only by the offline subprocess tests, never by a production hook.
	function hookFixtureTrace(string $event): void {
		$trace = getenv('DNSAPI_FIXTURE_TRACE');
		if($trace) file_put_contents($trace, $event . PHP_EOL, FILE_APPEND);
	}

	class HookFixtureAPI {
		private string $path;
		function __construct(private string $zone = '') {
			$this->path = getenv('DNSAPI_FIXTURE_STATE') . ($zone === '' ? '' : '.' . $zone);
		}
		function getRecords() {
			if(getenv('DNSAPI_FIXTURE_FAILURE') === 'read') return false;
			return file_exists($this->path) ? json_decode(file_get_contents($this->path), true) : array();
		}
		function createRecord($name = null, $type = null, $value = null, $ttl = null, $record = null) {
			$journal = json_decode(file_get_contents(getenv('DNSAPI_JOURNAL_FILE')), true);
			$prepared = array_filter($journal['journal'], fn($entry) => $entry['phase'] === 'prepared' && $entry['CERTBOT_VALIDATION'] === $value);
			if(!$prepared) throw new RuntimeException('NO_PREPARED_INTENT');
			$records = $this->getRecords();
			foreach($records as $existing)
				if(isset($existing['records']) && $existing['ttl'] !== $ttl) throw new RuntimeException('FIXTURE_TTL_CONFLICT');
			$id = hash('sha256', $value);
			$record = array('id' => $id, 'name' => $name, 'type' => $type, 'value' => $value, 'ttl' => $ttl);
			$records[$id] = $record;
			file_put_contents($this->path, json_encode($records));
			hookFixtureTrace('create ' . $name);
			if(getenv('DNSAPI_FIXTURE_FAILURE') === 'crash') exit(70);
			if(in_array(getenv('DNSAPI_FIXTURE_FAILURE'), array('after-write', 'after-write-pending'), true)) throw new RuntimeException('PROVIDER_RESPONSE_INVALID');
			return $record;
		}
		function deleteRecord($record = null, $value = null) {
			if(getenv('DNSAPI_FIXTURE_FAILURE') === 'after-write-pending') return false;
			if($this->zone !== '' && getenv('DNSAPI_FIXTURE_DELETE_FAILURE_ZONE') === $this->zone) return false;
			if(!is_string($value) || $value === '') throw new RuntimeException('UNSAFE_DELETE');
			$records = $this->getRecords();
			if(($records[$record['id']]['value'] ?? null) !== $value) throw new RuntimeException('FIXTURE_DELETE_MISMATCH');
			unset($records[$record['id']]);
			file_put_contents($this->path, json_encode($records));
			return true;
		}
	}
	$fixtureZones = json_decode(getenv('DNSAPI_FIXTURE_ZONE_IPS') ?: '{}', true, 512, JSON_THROW_ON_ERROR);
	$GLOBALS['dnsapiProviderFactory'] = fn($class, $zoneID, $options) => new HookFixtureAPI($fixtureZones ? $options['zoneName'] : '');
	$GLOBALS['dnsapiDNSRunner'] = function($args, $timeout) use ($fixtureZones) {
		$type = $args[6];
		if(getenv('DNSAPI_FIXTURE_FAILURE') === 'authority' && ($type !== 'TXT' || in_array('+norecurse', $args, true))) throw new RuntimeException('UNEXPECTED_AUTHORITY_QUERY');
		$name = $args[4];
		hookFixtureTrace("query $type $name " . $args[2]);
		$authoritative = in_array('+norecurse', $args, true);
		$answers = '';
		if($type === 'NS') {
			$nameserver = $fixtureZones ? 'ns.' . $name : 'ns.example.test.';
			$answers = "$name 120 IN NS $nameserver\n";
		}
		if($type === 'A') {
			$ip = $fixtureZones ? ($fixtureZones[rtrim(substr($name, 3), '.')] ?? null) : '192.0.2.53';
			if($ip !== null) $answers = "$name 120 IN A $ip\n";
		}
		if($type === 'TXT') {
			$zone = '';
			foreach($fixtureZones as $candidate => $ip)
				if(str_ends_with($name, '.' . $candidate . '.')) $zone = $candidate;
			if($fixtureZones && $zone === '') throw new RuntimeException('UNEXPECTED_FIXTURE_ZONE');
			if($fixtureZones && $authoritative && $args[2] !== '@' . $fixtureZones[$zone]) throw new RuntimeException('UNEXPECTED_FIXTURE_AUTHORITY');
			$api = new HookFixtureAPI($zone);
			foreach($api->getRecords() ?: array() as $record)
				foreach($record['records'] ?? array(array('value' => $record['value'])) as $part)
					$answers .= "$name 120 IN TXT \"" . trim($part['value'], '"') . "\"\n";
		}
		if($type === 'TXT' && getenv('DNSAPI_FIXTURE_FAILURE') === 'dns') $answers = '';
		if($type === 'TXT' && (getenv('DNSAPI_FIXTURE_FAILURE') === 'preflight-refused'
			|| ($authoritative && getenv('DNSAPI_FIXTURE_REFUSED_NAME') === $name)))
			return array('output' => ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1\n;; flags: qr ra; QUERY: 1\n;; ANSWER SECTION:\n", 'exit' => 0, 'duration_ms' => 1);
		if($type === 'TXT' && getenv('DNSAPI_FIXTURE_FAILURE') === 'dns-delayed') {
			static $queries = 0;
			if(++$queries <= 3) return array('output' => ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n;; flags: qr rd ra; QUERY: 1\n;; ANSWER SECTION:\n;; AUTHORITY SECTION:\nexample.test. 3600 IN SOA ns.example.test. hostmaster.example.test. 1 2 3 4 3600\n", 'exit' => 0, 'duration_ms' => 1);
		}
		return array('output' => ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr aa; QUERY: 1\n;; ANSWER SECTION:\n" . $answers, 'exit' => 0, 'duration_ms' => 1);
	};

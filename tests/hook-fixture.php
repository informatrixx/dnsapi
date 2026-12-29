<?php
	// Loaded only by the offline subprocess tests, never by a production hook.
	class HookFixtureAPI {
		private string $path;
		function __construct() { $this->path = getenv('DNSAPI_FIXTURE_STATE'); }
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
			if(getenv('DNSAPI_FIXTURE_FAILURE') === 'crash') exit(70);
			if(in_array(getenv('DNSAPI_FIXTURE_FAILURE'), array('after-write', 'after-write-pending'), true)) throw new RuntimeException('PROVIDER_RESPONSE_INVALID');
			return $record;
		}
		function deleteRecord($record = null, $value = null) {
			if(getenv('DNSAPI_FIXTURE_FAILURE') === 'after-write-pending') return false;
			if(!is_string($value) || $value === '') throw new RuntimeException('UNSAFE_DELETE');
			$records = $this->getRecords();
			unset($records[$record['id']]);
			file_put_contents($this->path, json_encode($records));
			return true;
		}
	}
	$GLOBALS['dnsapiProviderFactory'] = fn() => new HookFixtureAPI();
	$GLOBALS['dnsapiDNSRunner'] = function($args, $timeout) {
		if(getenv('DNSAPI_FIXTURE_DNS_TRACE')) file_put_contents(getenv('DNSAPI_FIXTURE_DNS_TRACE'), "query\n", FILE_APPEND);
		$type = $args[6];
		if(getenv('DNSAPI_FIXTURE_FAILURE') === 'authority' && ($type !== 'TXT' || in_array('+norecurse', $args, true))) throw new RuntimeException('UNEXPECTED_AUTHORITY_QUERY');
		$name = $args[4];
		$answers = '';
		if($type === 'NS') $answers = "$name 120 IN NS ns.example.test.\n";
		if($type === 'A') $answers = "$name 120 IN A 192.0.2.53\n";
		if($type === 'TXT') {
			$api = new HookFixtureAPI();
			foreach($api->getRecords() ?: array() as $record)
				foreach($record['records'] ?? array(array('value' => $record['value'])) as $part)
					$answers .= "$name 120 IN TXT \"" . trim($part['value'], '"') . "\"\n";
		}
		if($type === 'TXT' && getenv('DNSAPI_FIXTURE_FAILURE') === 'dns') $answers = '';
		if($type === 'TXT' && getenv('DNSAPI_FIXTURE_FAILURE') === 'preflight-refused') return array('output' => ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1\n;; flags: qr ra; QUERY: 1\n;; ANSWER SECTION:\n", 'exit' => 0, 'duration_ms' => 1);
		if($type === 'TXT' && getenv('DNSAPI_FIXTURE_FAILURE') === 'dns-delayed') {
			static $queries = 0;
			if(++$queries <= 3) return array('output' => ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n;; flags: qr rd ra; QUERY: 1\n;; ANSWER SECTION:\n;; AUTHORITY SECTION:\nexample.test. 3600 IN SOA ns.example.test. hostmaster.example.test. 1 2 3 4 3600\n", 'exit' => 0, 'duration_ms' => 1);
		}
		return array('output' => ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr aa; QUERY: 1\n;; ANSWER SECTION:\n" . $answers, 'exit' => 0, 'duration_ms' => 1);
	};

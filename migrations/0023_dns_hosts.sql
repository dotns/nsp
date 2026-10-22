-- Names the DNS forwarder answers locally, as a JSON object name -> IPv4.
ALTER TABLE dns_settings ADD COLUMN hosts TEXT NOT NULL DEFAULT '{}';

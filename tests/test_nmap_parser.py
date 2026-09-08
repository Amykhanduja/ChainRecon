import os
import tempfile
import unittest
from backend.discovery.models import Asset
from backend.discovery.nmap_scanner import parse_nmap_xml, enrich_assets_with_nmap, ingest_nmap_file

class TestNmapParser(unittest.TestCase):
    def setUp(self):
        self.sample_xml = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - 192.168.1.1 192.168.1.2">
<host starttime="1628100000" endtime="1628100010">
  <status state="up" reason="localhost-response" reason_ttl="0"/>
  <address addr="192.168.1.1" addrtype="ipv4"/>
  <hostnames>
    <hostname name="router.local" type="PTR"/>
  </hostnames>
  <ports>
    <port protocol="tcp" portid="22">
      <state state="open" reason="syn-ack" reason_ttl="64"/>
      <service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.1" extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:8.2p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service>
    </port>
    <port protocol="tcp" portid="80">
      <state state="open" reason="syn-ack" reason_ttl="64"/>
      <service name="http" product="nginx" version="1.18.0" extrainfo="Ubuntu" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service>
    </port>
    <port protocol="tcp" portid="443">
      <state state="closed" reason="conn-refused" reason_ttl="64"/>
    </port>
    <port protocol="tcp" portid="8080">
      <state state="open" reason="syn-ack" reason_ttl="64"/>
      <service name="http-proxy" method="table" conf="3"/>
    </port>
  </ports>
</host>
<host starttime="1628100000" endtime="1628100010">
  <status state="up" reason="localhost-response" reason_ttl="0"/>
  <address addr="192.168.1.2" addrtype="ipv4"/>
  <ports>
    <port protocol="tcp" portid="3306">
      <state state="filtered" reason="no-response" reason_ttl="0"/>
    </port>
  </ports>
</host>
</nmaprun>
"""

        self.malformed_xml = "<nmaprun><host><address addr='192.168.1.1' addrtype='ipv4'/>"
        
        self.empty_xml = ""

    def test_parse_nmap_xml_success(self):
        result = parse_nmap_xml(self.sample_xml)
        
        self.assertIn("192.168.1.1", result)
        self.assertIn("192.168.1.2", result)
        
        host1 = result["192.168.1.1"]
        self.assertEqual(host1["ports"], [22, 80, 443, 8080])
        
        # Test open port parsing with product and version
        self.assertEqual(host1["services"][22], "tcp|open|ssh|OpenSSH|8.2p1 Ubuntu 4ubuntu0.1")
        self.assertEqual(host1["services"][80], "tcp|open|http|nginx|1.18.0")
        
        # Test closed port
        self.assertEqual(host1["services"][443], "tcp|closed")
        
        # Test port missing product/version fields
        self.assertEqual(host1["services"][8080], "tcp|open|http-proxy")
        
        # Test filtered port
        host2 = result["192.168.1.2"]
        self.assertEqual(host2["ports"], [3306])
        self.assertEqual(host2["services"][3306], "tcp|filtered")

    def test_enrich_assets_with_nmap(self):
        assets = [
            Asset(domain="router.local", ip_address="192.168.1.1"),
            Asset(domain="db.local", ip_address="192.168.1.2"),
            Asset(domain="unknown.local", ip_address="192.168.1.99")
        ]
        
        enrich_assets_with_nmap(assets, self.sample_xml)
        
        # Assert asset 1 enriched properly
        self.assertEqual(assets[0].ports, [22, 80, 443, 8080])
        self.assertEqual(assets[0].services[22], "tcp|open|ssh|OpenSSH|8.2p1 Ubuntu 4ubuntu0.1")
        
        # Assert asset 2 enriched properly
        self.assertEqual(assets[1].ports, [3306])
        self.assertEqual(assets[1].services[3306], "tcp|filtered")
        
        # Assert asset 3 unchanged
        self.assertEqual(assets[2].ports, [])
        self.assertEqual(assets[2].services, {})

    def test_parse_nmap_xml_malformed(self):
        result = parse_nmap_xml(self.malformed_xml)
        self.assertEqual(result, {})

    def test_parse_nmap_xml_empty(self):
        result = parse_nmap_xml(self.empty_xml)
        self.assertEqual(result, {})

    def test_ingest_nmap_file_success(self):
        assets = [
            Asset(domain="router.local", ip_address="192.168.1.1"),
            Asset(domain="db.local", ip_address="192.168.1.2"),
            Asset(domain="missing.local", ip_address="192.168.1.99")
        ]
        
        # Write static XML to temp file
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.xml') as tf:
            tf.write(self.sample_xml)
            temp_path = tf.name
            
        try:
            # Run ingestion
            success = ingest_nmap_file(assets, temp_path)
            
            self.assertTrue(success)
            self.assertEqual(assets[0].ports, [22, 80, 443, 8080])
            self.assertEqual(assets[0].services[22], "tcp|open|ssh|OpenSSH|8.2p1 Ubuntu 4ubuntu0.1")
            
            self.assertEqual(assets[1].ports, [3306])
            
            # Asset with no matching IP is unchanged
            self.assertEqual(assets[2].ports, [])
            
        finally:
            os.remove(temp_path)

    def test_ingest_nmap_file_missing(self):
        assets = [Asset(domain="router.local", ip_address="192.168.1.1")]
        success = ingest_nmap_file(assets, "does_not_exist.xml")
        
        self.assertFalse(success)
        self.assertEqual(assets[0].ports, [])

if __name__ == '__main__':
    unittest.main()

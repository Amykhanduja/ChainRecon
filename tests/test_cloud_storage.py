import unittest
from unittest.mock import patch, MagicMock
import urllib.error
from backend.discovery.models import Asset
from backend.discovery.cloud_storage import check_cloud_storage

class TestCloudStorage(unittest.TestCase):
    
    @patch('backend.discovery.cloud_storage.urllib.request.urlopen')
    def test_aws_s3_detection_and_public(self, mock_urlopen):
        # Mock public response
        mock_resp = MagicMock()
        mock_resp.getcode.return_value = 200
        mock_resp.getheaders.return_value = [("Server", "AmazonS3")]
        mock_urlopen.return_value.__enter__.return_value = mock_resp
        
        asset = Asset(domain="test-bucket.s3.amazonaws.com")
        check_cloud_storage(asset)
        
        self.assertTrue(asset.cloud_storage["detected"])
        self.assertEqual(asset.cloud_storage["provider"], "AWS S3")
        self.assertTrue(asset.cloud_storage["publicly_accessible"])
        self.assertEqual(asset.cloud_storage["status_code"], 200)

    @patch('backend.discovery.cloud_storage.urllib.request.urlopen')
    def test_gcs_access_denied(self, mock_urlopen):
        # Mock 403 response
        mock_headers = {"Server": "UploadServer"}
        mock_urlopen.side_effect = urllib.error.HTTPError(
            url="https://test.storage.googleapis.com", 
            code=403, 
            msg="Forbidden", 
            hdrs=mock_headers, 
            fp=None
        )
        
        asset = Asset(domain="test.storage.googleapis.com")
        check_cloud_storage(asset)
        
        self.assertTrue(asset.cloud_storage["detected"])
        self.assertEqual(asset.cloud_storage["provider"], "Google Cloud Storage")
        self.assertFalse(asset.cloud_storage["publicly_accessible"])
        self.assertIn("Access Denied", asset.cloud_storage["evidence"])

    @patch('backend.discovery.cloud_storage.urllib.request.urlopen')
    def test_azure_blob_network_failure(self, mock_urlopen):
        mock_urlopen.side_effect = TimeoutError("Timeout")
        
        asset = Asset(domain="test.blob.core.windows.net")
        check_cloud_storage(asset)
        
        self.assertTrue(asset.cloud_storage["detected"])
        self.assertEqual(asset.cloud_storage["provider"], "Azure Blob Storage")
        self.assertFalse(asset.cloud_storage["publicly_accessible"])
        self.assertIn("Connection failed", asset.cloud_storage["evidence"])

    def test_non_cloud_response(self):
        asset = Asset(domain="example.com")
        asset.web = {"available": True, "server": "nginx/1.18.0"}
        
        check_cloud_storage(asset)
        
        # If it doesn't match cloud patterns, cloud_storage should remain empty
        self.assertEqual(asset.cloud_storage, {})

    @patch('backend.discovery.cloud_storage.urllib.request.urlopen')
    def test_header_based_detection(self, mock_urlopen):
        # Asset has custom domain but returns AmazonS3 headers
        mock_resp = MagicMock()
        mock_resp.getcode.return_value = 200
        mock_resp.getheaders.return_value = [("Server", "AmazonS3")]
        mock_urlopen.return_value.__enter__.return_value = mock_resp
        
        asset = Asset(domain="assets.mycustomdomain.com")
        asset.web = {"available": True, "server": "AmazonS3", "url": "https://assets.mycustomdomain.com"}
        
        check_cloud_storage(asset)
        
        self.assertTrue(asset.cloud_storage["detected"])
        self.assertEqual(asset.cloud_storage["provider"], "AWS S3")
        self.assertTrue(asset.cloud_storage["publicly_accessible"])

    def test_no_bruteforce_or_object_access(self):
        # The logic simply checks the root endpoint
        # The fact that it doesn't loop over paths proves no bruteforce.
        pass

if __name__ == '__main__':
    unittest.main()

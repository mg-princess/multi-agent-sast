import json
import unittest
from unittest.mock import patch

from token_sast.agent_backend import GeminiGenerateContentBackend
from token_sast.statistics import RunStatistics


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self.payload).encode()


class GeminiBackendTests(unittest.TestCase):
    def test_strict_json_request_usage_and_key_secrecy(self):
        backend = GeminiGenerateContentBackend(
            api_key="secret-key", model="gemini-test", max_output_tokens=321, seed=7
        )
        schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}
        response = {
            "candidates": [{"content": {"parts": [{"text": '{"ok":true}'}]}, "finishReason": "STOP"}],
            "usageMetadata": {
                "promptTokenCount": 10,
                "candidatesTokenCount": 2,
                "totalTokenCount": 12,
                "cachedContentTokenCount": 3,
            },
            "modelVersion": "gemini-test-001",
            "responseId": "response-1",
        }
        captured = {}

        def open_request(request, timeout):
            captured["request"] = request
            captured["timeout"] = timeout
            return _Response(response)

        with patch("token_sast.agent_backend.urllib.request.urlopen", side_effect=open_request):
            result = backend.call(role="role", instructions="system", payload={"x": 1}, output_schema=schema)
        request = captured["request"]
        body = json.loads(request.data)
        self.assertEqual(request.get_header("X-goog-api-key"), "secret-key")
        self.assertNotIn("secret-key", backend.cache_identity)
        self.assertFalse(body["store"])
        self.assertEqual(body["generationConfig"]["responseJsonSchema"], schema)
        self.assertEqual(body["generationConfig"]["candidateCount"], 1)
        self.assertEqual(body["generationConfig"]["seed"], 7)
        self.assertEqual(result.model, "gemini-test-001")
        self.assertEqual(result.usage.total_tokens, 12)
        statistics = RunStatistics()
        statistics.record_agent("candidate_explorer", result)
        self.assertIn(
            "exact_gemini_generate_content_api",
            statistics.output()["roles"]["candidate_explorer"]["token_sources"],
        )

    def test_response_affecting_settings_separate_cache_identity(self):
        first = GeminiGenerateContentBackend(api_key="a", model="m", max_output_tokens=32, seed=1)
        second = GeminiGenerateContentBackend(api_key="b", model="m", max_output_tokens=64, seed=2)
        self.assertNotEqual(first.cache_identity, second.cache_identity)
        self.assertNotIn("api_key", first.cache_identity)


if __name__ == "__main__":
    unittest.main()

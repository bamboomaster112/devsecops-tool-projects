import unittest
from http.server import HTTPServer
from threading import Thread
from urllib.request import urlopen

from server import Health


class HealthTest(unittest.TestCase):
    def test_ok(self):
        server = HTTPServer(("127.0.0.1", 0), Health)
        Thread(target=server.serve_forever, daemon=True).start()
        with urlopen(f"http://127.0.0.1:{server.server_port}/") as response:
            self.assertEqual(response.read(), b"ok\n")
        server.shutdown()


if __name__ == "__main__":
    unittest.main()

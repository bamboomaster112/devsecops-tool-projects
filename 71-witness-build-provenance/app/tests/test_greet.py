import sys, unittest
sys.path.insert(0, "src")
import greet
class T(unittest.TestCase):
    def test_hello(self):
        self.assertIn("KodeBox", greet.hello("KodeBox"))

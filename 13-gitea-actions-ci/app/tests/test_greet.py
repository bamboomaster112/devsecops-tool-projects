import unittest

from greeter.greet import greet


class GreetTest(unittest.TestCase):
    def test_name(self):
        self.assertEqual(greet("Asha"), "Hello, Asha!")

    def test_blank_name(self):
        self.assertEqual(greet("  "), "Hello, there!")


if __name__ == "__main__":
    unittest.main()

import unittest
from invite_reference import InviteAge, AdmissionClock, ReceiverAdmission, normalize_code

class TestInvite(unittest.TestCase):
    def test_ascii_grouping(self):
        self.assertEqual(normalize_code("012 345-678 901"), "012345678901")
    def test_japanese_grouping(self):
        self.assertEqual(normalize_code("０１２　３４５－６７８　９０１"), "012345678901")
    def test_invalid(self):
        for v in ("01234567890", "0123456789012", "٠١٢٣٤٥٦٧٨٩٠١",
                  "012\u200b345678901", "012\u2013345678901", "012\t345678901",
                  "0"*65, "①12345678901"):
            with self.subTest(v=v), self.assertRaises(ValueError):
                normalize_code(v)
    def test_boundary_and_sticky_expiry(self):
        a=InviteAge(10,1000)
        self.assertTrue(a.valid(129.999,1119.999))
        self.assertFalse(a.valid(130,1120))
        self.assertFalse(a.valid(10,1000))
    def test_sleep(self):
        a=InviteAge(0,1000)
        self.assertFalse(a.valid(10,1100))
    def test_backward_wall(self):
        a=InviteAge(0,1000)
        self.assertTrue(a.valid(20,1020))
        self.assertFalse(a.valid(25,1019))
        self.assertFalse(a.valid(30,1030))
    def test_uncertain_resume(self):
        self.assertFalse(InviteAge(0,1000).valid(10,1010,True))
    def test_clock_drift_accumulation(self):
        a=InviteAge(0,1000)
        self.assertTrue(a.valid(10,1011))
        self.assertTrue(a.valid(20,1022))
        self.assertFalse(a.valid(30,1033))
    def test_invalid_clock(self):
        self.assertFalse(InviteAge(0,1000).valid(10,float("nan")))
    def test_non_numeric_clock_fails_closed(self):
        for v in (None, "1010", True):
            with self.subTest(v=v):
                a=InviteAge(0,1000)
                self.assertFalse(a.valid(10,v))
                self.assertFalse(a.valid(10,1010))
        with self.assertRaises(ValueError):
            InviteAge(0,None)
    def test_extreme_clock_input_fails_closed(self):
        for v in (10**500, -1, -1e308, 1e308, float("inf")):
            with self.subTest(v=v):
                a=InviteAge(0,1000)
                self.assertFalse(a.valid(10,v))
                self.assertFalse(a.valid(10,1010))
                with self.assertRaises(ValueError):
                    InviteAge(0,v)

    def test_admission_clock_never_refunds_uncertain_time(self):
        c=AdmissionClock()
        self.assertEqual(c.observe(0,1000),0)
        self.assertEqual(c.observe(10,1010),10)
        self.assertEqual(c.observe(10,1100),10)  # slept, monotonic stalled
        self.assertEqual(c.observe(5,1101),10)  # regression
        self.assertEqual(c.observe(6,None),10)
        self.assertEqual(c.observe(50,1150),10) # first valid after invalid
        self.assertEqual(c.observe(51,1151),11)
        self.assertEqual(c.observe(1000,2100,uncertain_resume=True),11)
        self.assertEqual(c.observe(1001,2101),12)

    def test_receiver_attempt_gate(self):
        g=ReceiverAdmission()
        self.assertFalse(g.start(0,1000,False))
        self.assertTrue(g.start(0,1000,True))
        self.assertFalse(g.start(1,1001,True)) # one in flight
        g.finish()
        self.assertTrue(g.start(2,1002,True))
        g.finish()
        self.assertTrue(g.start(3,1003,True))
        g.finish()
        self.assertFalse(g.start(59,1059,True))
        self.assertTrue(g.start(60,1060,True)) # first start expires at 60

    def test_receiver_gate_clock_jump_cannot_refill(self):
        g=ReceiverAdmission()
        for i in range(3):
            self.assertTrue(g.start(i,1000+i,True))
            g.finish()
        self.assertFalse(g.start(2,5000,True))
        self.assertFalse(g.start(3,5001,True))
        self.assertFalse(g.start(1000,6000,True,uncertain_resume=True))
        self.assertTrue(g.start(1060,6060,True))

if __name__ == "__main__":
    unittest.main()

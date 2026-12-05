import unittest
from eta_reference import Estimator
class TestEstimator(unittest.TestCase):
    def test_steady(self):
        e=Estimator()
        for i in range(1,5): s=e.observe(i, i*1000, 10000)
        self.assertEqual(s["state"],"active")
        self.assertAlmostEqual(s["eta"],6.5)
        self.assertEqual(s["confidence"],"high")
    def test_stall(self):
        e=Estimator()
        e.observe(1,1000,10000)
        self.assertEqual(e.observe(6,1000,10000)["state"],"stalled")
    def test_pause_reset(self):
        e=Estimator()
        e.observe(1,1000,10000)
        self.assertEqual(e.observe(2,1000,10000,True)["state"],"paused")
        self.assertEqual(e.observe(20,2000,10000)["state"],"estimating")
    def test_zero(self):
        self.assertEqual(Estimator().observe(0,0,0)["state"],"verifying")
    def test_invalid(self):
        self.assertEqual(Estimator().observe(-1,0,100)["state"],"invalid")
    def test_step(self):
        e=Estimator()
        for i in range(1,5): s=e.observe(i,i*1000,100000)
        old=s["rate"]
        s=e.observe(5,8000,100000)
        self.assertGreater(s["rate"],old)
        self.assertLess(s["rate"],4000)
    def test_rollback_resets_baseline(self):
        e=Estimator()
        for i in range(1,6): e.observe(i,i*1000,100000)
        self.assertEqual(e.observe(6,3000,100000)["state"],"invalid")
        s=e.observe(7,4000,100000)
        self.assertNotEqual(s["state"],"invalid")
        self.assertEqual(s["rate"],1000)
    def test_clock_backward_resets_baseline(self):
        e=Estimator()
        for i in range(1,6): e.observe(i,i*1000,100000)
        self.assertEqual(e.observe(2,6000,100000)["state"],"invalid")
        self.assertNotEqual(e.observe(3,7000,100000)["state"],"invalid")
    def test_non_finite_bytes(self):
        inf=float("inf")
        self.assertEqual(Estimator().observe(1,1000,inf)["state"],"invalid")
        self.assertEqual(Estimator().observe(1,inf,inf)["state"],"invalid")
        self.assertEqual(Estimator().observe(1,float("nan"),100)["state"],"invalid")
    def test_doc_example(self):
        e=Estimator(); M=2**20
        e.fast=e.slow=10*M; e.var=(2*M)**2; e.n=4
        s=e.observe(.5,5*M,5*M+2048*M)
        self.assertEqual(round(s["eta"]/60),4)
        self.assertAlmostEqual(s["eta"],2048/9+.5,delta=2)
    def test_nonzero_start_time(self):
        e=Estimator(now=500, confirmed=100, total=10000)
        for i in range(1,5): s=e.observe(500+i,100+i*1000,10000)
        self.assertAlmostEqual(s["rate"],1000)
    def test_resume_excludes_pause(self):
        e=Estimator()
        e.observe(1,1000,10000)
        e.observe(2,1000,10000,True)
        s=e.observe(100,1000,10000)
        self.assertEqual(s["rate"],0)
        s=e.observe(101,2000,10000)
        self.assertEqual(s["rate"],1000)
    def test_invalid_value_does_not_mutate(self):
        e=Estimator()
        for v in (float("inf"),float("nan"),.5,True,-1,21*2**30,10**500):
            self.assertEqual(e.observe(1,0,v)["state"],"invalid")
        self.assertEqual(e.observe(1,100,1000)["rate"],100)
    def test_total_change_requires_reset(self):
        e=Estimator(total=10000)
        e.observe(1,1000,10000)
        self.assertEqual(e.observe(2,2000,20000)["state"],"invalid")
        e.reset(2,2000,20000)
        self.assertEqual(e.observe(3,3000,20000)["rate"],1000)
    def test_regression_within_sampling_window(self):
        e=Estimator()
        e.observe(1,1000,10000)
        self.assertEqual(e.observe(1.4,3000,10000)["state"],"sampling")
        self.assertEqual(e.observe(1.2,3000,10000)["state"],"invalid")
        e=Estimator()
        e.observe(1,1000,10000)
        e.observe(1.4,3000,10000)
        self.assertEqual(e.observe(1.6,2000,10000)["state"],"invalid")
        self.assertEqual(e.observe(2.6,3000,10000)["rate"],1000)
    def test_rollback_during_pause_preserves_paused_state(self):
        e=Estimator()
        e.observe(1,1000,10000)
        e.observe(2,1000,10000,True)
        self.assertEqual(e.observe(3,500,10000,True)["state"],"invalid")
        s=e.observe(100,500,10000)
        self.assertEqual(s["state"],"estimating")
        self.assertEqual(s["rate"],0)
        self.assertEqual(e.observe(101,1500,10000)["rate"],1000)
if __name__=="__main__": unittest.main()

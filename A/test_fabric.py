import copy
import unittest
from multi_gpu import appraise_fabric


class Fabric(unittest.TestCase):
    def setUp(self):
        self.nonce = "test"
        self.ranks = [{"rank": n, "uuid": str(n)} for n in range(8)]
        rp = [dict(**r, gpu_ueid="gpu"+str(i), pdi=f"{100+i:016X}", gpu_driver="r1",
                   gpu_hwmodel="test", gpu_vbios="v1") for i, r in enumerate(self.ranks)]
        sp = [dict(ueid="sw"+str(n), pdi=f"{200+n:016X}", bios="s1") for n in range(4)]
        self.policy = {"ranks": rp, "switches": sp}
        chain = {"x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "good"}
        self.gpus, self.switches = [], []
        for device, rows, target in (("gpu", rp, self.gpus), ("switch", sp, self.switches)):
            for row in rows:
                prefix = "x-nvidia-" + device + "-"
                g = {"x-nvidia-device-type": "gpu" if device == "gpu" else "nvswitch",
                     "eat_nonce": self.nonce, "secboot": True, "dbgstat": "disabled", "measres": "success"}
                keys = ["attestation-report"]
                if device == "gpu":
                    g.update(ueid=row["gpu_ueid"], hwmodel="test")
                    g[prefix+"switch-pdis"] = [s["pdi"] for s in sp]
                    g[prefix+"driver-version"], g[prefix+"vbios-version"] = "r1", "v1"
                    keys += ["vbios-rim", "driver-rim"]
                else:
                    g.update(ueid=row["ueid"])
                    g[prefix+"pdi"], g[prefix+"bios-version"] = row["pdi"], row["bios"]
                    g[prefix+"gpu-pdis"] = [r["pdi"] for r in rp]
                    keys += ["bios-rim"]
                for k in keys:
                    g[prefix+k+"-cert-chain"] = chain.copy()
                    g[prefix+k+"-signature-verified"] = True
                g[prefix+"attestation-report-nonce-match"] = True
                g[prefix+"attestation-report-cert-chain-fwid-match"] = True
                target.append(g)

    def check(self, gpus=None, switches=None, ranks=None):
        appraise_fabric(self.gpus if gpus is None else gpus, self.switches if switches is None else switches,
                        self.ranks if ranks is None else ranks, self.policy, self.nonce)

    def test_a3_full_inert_fabric(self):
        self.check()

    def test_a3_reject_missing_rank_or_switch_and_unsupported_pdis(self):
        with self.assertRaises(ValueError): self.check(gpus=self.gpus[:-1])
        with self.assertRaises(ValueError): self.check(switches=self.switches[:-1])
        with self.assertRaises(ValueError): self.check(ranks=[self.ranks[0]] * 8)
        for devices, key in ((self.gpus, "x-nvidia-gpu-switch-pdis"),
                             (self.switches, "x-nvidia-switch-gpu-pdis")):
            with self.subTest(key=key):
                backup = copy.deepcopy(devices[0])
                devices[0][key].pop()
                with self.assertRaises(ValueError): self.check()
                del devices[0][key]
                with self.assertRaises(KeyError): self.check()
                devices[0] = backup

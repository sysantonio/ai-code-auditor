from collections import Counter
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from ai_code_auditor.architecture import policy
from ai_code_auditor.scan import audit_local

HAS_NATIVE = importlib.util.find_spec("tree_sitter") is not None


class ArchitectureTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_operator_boundary_matches_only_module_segments(self):
        (self.root / "domain").mkdir()
        (self.root / "domain" / "service.py").write_text(
            "import infrastructure.db\nfrom infrastructure import client\n"
            "import infrastructure_extra\n", encoding="utf-8")
        boundaries = policy({"version": 1, "boundaries": [{
            "id": "domain-no-infra", "language": "python", "from": "domain",
            "deny": "infrastructure",
        }]})
        result = audit_local(self.root, ("python",), boundaries=boundaries)
        self.assertEqual([f.rule for f in result.findings], ["ARCH003", "ARCH003"])

    def test_invalid_boundary(self):
        for prefix in ["../domain", "domain/*", "domain/"]:
            with self.assertRaises(ValueError):
                policy({"version": 1, "boundaries": [{
                    "id": "bad", "language": "php", "from": prefix, "deny": "App\\Infra",
                }]})


@skipUnless(HAS_NATIVE, "native parser required")
class FrameworkTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def scan(self, source, boundaries=()):
        (self.root / "domain").mkdir(exist_ok=True)
        (self.root / "domain" / "service.php").write_text(source, encoding="utf-8")
        return audit_local(self.root, ("php",), boundaries=boundaries)

    def test_laravel_and_doctrine_typed_calls(self):
        report = self.scan(r"""<?php
namespace App\Domain;
use Illuminate\Support\Facades\DB as Store;
use Illuminate\Database\Eloquent\Builder;
use Doctrine\ORM\EntityManagerInterface as Manager;
function loadAll(Builder $builder, Manager $manager, $ids) {
    $builder->get();
    foreach ($ids as $id) {
        Store::select('SELECT 1');
        Store::table('orders')->where('id', $id)->get();
        $builder->first();
        $manager->find(Order::class, $id);
        $unknown->find($id);
    }
}
""")
        self.assertEqual(Counter(f.rule for f in report.findings),
                         {"PERF007": 3, "PERF008": 1}, report.findings)

    def test_shadowing_and_unrelated_lookalikes(self):
        report = self.scan(r"""<?php
use Illuminate\Database\Eloquent\Builder;
use Other\Store as DB;
function work(Builder $builder, $ids) {
    $builder = new Fake();
    foreach ($ids as $id) {
        DB::select('test');
        $builder->first();
        $closure = function () { \Illuminate\Support\Facades\DB::select('test'); };
    }
}
function clean($ids) {
    foreach (\Illuminate\Support\Facades\DB::select('SELECT 1') as $id) {
        consume($id);
    }
}
""")
        self.assertFalse(report.findings, report.findings)

    def test_php_boundary(self):
        rules = policy({"version": 1, "boundaries": [{
            "id": "domain-no-infra", "language": "php", "from": "domain",
            "deny": "App\\Infrastructure",
        }]})
        report = self.scan(r"""<?php
namespace App\Domain;
use App\Infrastructure\Orders as Repo;
use App\InfrastructureExtra\Orders as OtherRepo;
""", rules)
        self.assertEqual([f.rule for f in report.findings], ["ARCH003"])

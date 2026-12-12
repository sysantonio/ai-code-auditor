import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from ai_code_auditor.scan import audit_local

HAS_NATIVE=importlib.util.find_spec("tree_sitter") is not None


@skipUnless(HAS_NATIVE,"native parser required")
class EloquentTests(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.model=r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Order extends Model {
    public function customer() {
        return $this->belongsTo(Customer::class);
    }
}
"""
        self.write("Order.php",self.model)

    def write(self,path,code):
        (self.root/path).write_text(code,encoding="utf-8")

    def scan(self,code):
        self.write("Service.php",r"<?php namespace App\Service; use App\Models\Order as Purchase; "+code)
        return [f for f in audit_local(self.root,("php",)).findings if f.rule=="PERF009"]

    def test_cross_file_model_and_alias(self):
        self.assertEqual(len(self.scan("foreach (Purchase::all() as $row) { echo $row->customer->name; }")),1)
        self.assertEqual(len(self.scan("$rows = Purchase::query()->get(); foreach ($rows as $row) { echo $row->customer; }")),1)
        self.assertFalse(self.scan("foreach (Purchase::all() as $row) { echo $row->amount; }"))

    def test_eager_loading_and_default_with(self):
        self.assertFalse(self.scan("foreach (Purchase::with('customer')->get() as $row) { echo $row->customer; }"))
        self.assertFalse(self.scan("foreach (Purchase::query()->with(['customer'])->get() as $row) { echo $row->customer; }"))
        self.write("Order.php",self.model.replace("class Order extends Model {","class Order extends Model { protected $with = ['customer'];"))
        self.assertFalse(self.scan("foreach (Purchase::all() as $row) { echo $row->customer; }"))

    def test_unknown_model_rebinding_and_nonadjacent_assignment(self):
        self.assertFalse(self.scan("foreach (Other::all() as $row) { echo $row->customer; }"))
        self.assertFalse(self.scan("foreach (Purchase::all() as $row) { $row = other(); echo $row->customer; }"))
        self.assertFalse(self.scan("$rows = Purchase::all(); mutate($rows); foreach ($rows as $row) { echo $row->customer; }"))
        self.assertFalse(self.scan("foreach (Purchase::all() as $row) { $row->load('customer'); echo $row->customer; }"))

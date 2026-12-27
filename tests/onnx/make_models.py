"""Makes the models of audit_models_test and what ONNX Runtime calculates with them.

Needs numpy, scikit-learn, skl2onnx, onnx and onnxruntime. Run it in this folder.
"""
import csv
import warnings

import numpy as np
import onnx
import onnxruntime
from onnx import TensorProto, helper, numpy_helper
from skl2onnx import to_onnx
from skl2onnx.common.data_types import FloatTensorType, Int64TensorType, StringTensorType
from sklearn.compose import make_column_transformer
from sklearn.ensemble import GradientBoostingRegressor, HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

warnings.filterwarnings("ignore")
random = np.random.default_rng(43)
OPSETS = {"": 18, "ai.onnx.ml": 3}


def save(name, model):
    model.graph.name, model.producer_name = name, "ugarit"
    onnx.save(model, name + ".onnx")
    return onnxruntime.InferenceSession(model.SerializeToString(), providers=["CPUExecutionProvider"])


def values(output):
    if isinstance(output, list):  # ZipMap
        return [output[0][key] for key in output[0]]
    return np.ravel(output).tolist()


def write(name, session, columns, rows):
    """One line for each row: the inputs, then the values of all outputs."""
    with open(name + ".csv", "w", newline="", encoding="utf-8") as file:
        out = csv.writer(file, lineterminator="\n")
        for row in rows:
            results = session.run(None, columns(row))
            cells = [*row, *(value for output in results for value in values(output))]
            out.writerow(["" if isinstance(cell, float) and np.isnan(cell) else repr(cell) if isinstance(cell, float) else cell for cell in cells])


# Numbers and texts, each in an input of its own
cities = np.array(["Aleppo", "Damascus", "Latakia"])
age, pay = random.integers(18, 80, 300).astype(np.float32), np.round(random.normal(3000, 900, 300)).astype(np.float32)
city, visits = cities[random.integers(0, 3, 300)], random.integers(0, 6, 300)
buys = np.where(pay / 1000 + visits * 0.7 + (city == "Latakia") > 5, "yes", "no")
import pandas  # noqa: E402  skl2onnx takes the names of the inputs from it.

table = pandas.DataFrame({"age": age, "pay": pay, "city": city, "visits": visits})
model = make_pipeline(make_column_transformer((StandardScaler(), ["age", "pay"]), (OneHotEncoder(handle_unknown="ignore"), ["city", "visits"])), LogisticRegression()).fit(table, buys)
types = [("age", FloatTensorType([None, 1])), ("pay", FloatTensorType([None, 1])), ("city", StringTensorType([None, 1])), ("visits", Int64TensorType([None, 1]))]
rows = [[float(age[i]), float(pay[i]), str(city[i]), int(visits[i])] for i in range(60)] + [[30.0, 4000.0, "Homs", 9]]
write("customers", save("customers", to_onnx(model, initial_types=types, target_opset=OPSETS)),
      lambda row: {"age": np.array([[row[0]]], np.float32), "pay": np.array([[row[1]]], np.float32), "city": np.array([[row[2]]]), "visits": np.array([[row[3]]], np.int64)}, rows)

# Four numbers in one input
x = random.normal(size=(400, 4)).astype(np.float32)
kind = (x[:, 0] > 0).astype(int) + (x[:, 1] > 0.7)
amount = x @ [1, 2, 3, 4] + np.sin(3 * x[:, 0])
points = [[float(value) for value in row] for row in np.concatenate([x[:30], 3 * random.normal(size=(30, 4)).astype(np.float32)])]
for name, model in {
    "forest": RandomForestClassifier(8, max_depth=5, random_state=1).fit(x, kind),
    "boosted": GradientBoostingRegressor(n_estimators=20, random_state=1).fit(x, amount),
    "missing": HistGradientBoostingClassifier(max_iter=8, random_state=1).fit(np.where(random.random(x.shape) < 0.2, np.nan, x), kind > 0),
    "network": MLPClassifier((8, 5), max_iter=80, random_state=1).fit(x, kind),
}.items():
    options = {"zipmap": False} if name == "network" else None
    converted = to_onnx(model, x[:1], options={id(model): options} if options else None, target_opset=OPSETS)
    lines = [[float("nan") if name == "missing" and (r + c) % 5 == 0 else value for c, value in enumerate(row)] for r, row in enumerate(points)]
    write(name, save(name, converted), lambda row: {"X": np.array([row], np.float32)}, lines)

# 2 a + 3 b + 1, with two inputs
line = helper.make_graph(
    [helper.make_node("Mul", ["a", "two"], ["p"]), helper.make_node("Mul", ["b", "three"], ["q"]), helper.make_node("Add", ["p", "q"], ["s"]), helper.make_node("Add", ["s", "one"], ["y"])], "line",
    [helper.make_tensor_value_info(name, TensorProto.DOUBLE, [None, 1]) for name in "ab"], [helper.make_tensor_value_info("y", TensorProto.DOUBLE, [None, 1])],
    [numpy_helper.from_array(np.array(value, np.float64), name) for name, value in (("one", 1), ("two", 2), ("three", 3))])
save("line", helper.make_model(line, opset_imports=[helper.make_opsetid("", 18)], ir_version=8))

# Much work: a matrix multiplied with itself again and again
steps, last = [], "x"
for i in range(400):
    steps.append(helper.make_node("MatMul", [last, "m"], [f"v{i}"]))
    last = f"v{i}"
work = helper.make_graph(
    [helper.make_node("ConstantOfShape", ["size"], ["ones"], value=helper.make_tensor("one", TensorProto.FLOAT, [1], [0.001])), helper.make_node("Mul", ["a", "ones"], ["x"]),
     helper.make_node("Identity", ["x"], ["m"]), *steps, helper.make_node("ReduceSum", [last], ["y"], keepdims=0)], "work",
    [helper.make_tensor_value_info("a", TensorProto.FLOAT, [None, 1])], [helper.make_tensor_value_info("y", TensorProto.FLOAT, [])],
    [numpy_helper.from_array(np.array([400, 400], np.int64), "size")])
onnx.save(helper.make_model(work, opset_imports=[helper.make_opsetid("", 18)], ir_version=8), "work.onnx")

# An operator that is not supported
loop = helper.make_graph([helper.make_node("Conv", ["x", "w"], ["y"])], "conv", [helper.make_tensor_value_info("x", TensorProto.FLOAT, [None, 1, 5])],
                         [helper.make_tensor_value_info("y", TensorProto.FLOAT, None)], [numpy_helper.from_array(np.ones((1, 1, 3), np.float32), "w")])
onnx.save(helper.make_model(loop, opset_imports=[helper.make_opsetid("", 18)], ir_version=8), "conv.onnx")

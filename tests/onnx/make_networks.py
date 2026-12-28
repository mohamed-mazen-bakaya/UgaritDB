"""Makes networks.txt: small networks with the operators for pictures, sound and texts, and what ONNX Runtime
calculates with them. One line for each: name|the file of the model|the input|the output.

Needs numpy, onnx and onnxruntime. Run it in this folder.
"""
import json

import numpy as np
import onnx
import onnxruntime
from onnx import TensorProto, helper, numpy_helper

random = np.random.default_rng(43)
lines = []


def real(*dims):
    return np.round(random.normal(size=dims), 3).astype(np.float32)


def whole(*values):
    return np.array(values, np.int64)


def case(name, nodes, shape, constants=None, output="y", opset=18):
    """nodes: (operator, inputs, outputs, attributes). The input is x."""
    made = [helper.make_node(kind, inputs, outputs, **attributes) for kind, inputs, outputs, attributes in nodes]
    graph = helper.make_graph(made, name, [helper.make_tensor_value_info("x", TensorProto.FLOAT, [None, *shape])], [helper.make_tensor_value_info(output, TensorProto.FLOAT, None)],
                              [numpy_helper.from_array(value, key) for key, value in (constants or {}).items()])
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", opset)], ir_version=10)
    x = real(1, *shape)
    session = onnxruntime.InferenceSession(model.SerializeToString(), providers=["CPUExecutionProvider"])
    y = session.run([output], {"x": x})[0]
    lines.append("|".join([name, model.SerializeToString().hex(), json.dumps(x.tolist(), separators=(",", ":")), json.dumps([float(value) for value in np.ravel(y)], separators=(",", ":"))]))


def one(name, kind, shape, more=(), attributes=None, opset=18, outputs=("y",)):
    constants = {f"c{i}": value for i, value in enumerate(more) if value is not None}
    inputs = ["x"] + ["" if value is None else f"c{i}" for i, value in enumerate(more)]
    case(name, [(kind, inputs, list(outputs), attributes or {})], shape, constants, opset=opset)


one("conv_plain", "Conv", (2, 6, 5), [real(3, 2, 3, 3), real(3)])
one("conv_all", "Conv", (4, 9, 8), [real(6, 2, 3, 2), real(6)], {"group": 2, "strides": [2, 1], "dilations": [1, 2], "pads": [1, 0, 2, 1]})
one("conv_depth", "Conv", (3, 6, 6), [real(3, 1, 3, 3)], {"group": 3, "auto_pad": "SAME_UPPER", "strides": [2, 2]})
one("conv_lower", "Conv", (1, 7), [real(2, 1, 4)], {"auto_pad": "SAME_LOWER"})
one("conv_3d", "Conv", (1, 4, 4, 4), [real(2, 1, 2, 2, 2)])
one("back_plain", "ConvTranspose", (2, 4, 3), [real(2, 3, 3, 3), real(3)])
one("back_all", "ConvTranspose", (4, 4, 3), [real(4, 2, 3, 2)], {"group": 2, "strides": [2, 3], "dilations": [2, 1], "pads": [1, 0, 1, 1], "output_padding": [1, 2]})
one("back_shape", "ConvTranspose", (1, 4, 4), [real(1, 1, 3, 3)], {"strides": [2, 2], "output_shape": [8, 8]})
one("max_pool", "MaxPool", (2, 7, 6), [], {"kernel_shape": [3, 2], "strides": [2, 2], "pads": [1, 0, 1, 1], "dilations": [1, 2]})
one("max_pool_ceil", "MaxPool", (1, 8, 8), [], {"kernel_shape": [3, 3], "strides": [2, 2], "ceil_mode": 1})
one("mean_pool", "AveragePool", (2, 6, 6), [], {"kernel_shape": [3, 3], "strides": [2, 2], "pads": [1, 1, 1, 1]})
one("mean_pool_all", "AveragePool", (2, 6, 6), [], {"kernel_shape": [3, 3], "pads": [1, 1, 0, 0], "count_include_pad": 1})
one("global_max", "GlobalMaxPool", (3, 4, 5))
one("global_mean", "GlobalAveragePool", (3, 4, 5))
one("layer_norm", "LayerNormalization", (4, 6), [real(6), real(6)], {"epsilon": 1e-3})
one("layer_norm_two", "LayerNormalization", (4, 6), [real(4, 6)], {"axis": 1})
one("instance_norm", "InstanceNormalization", (3, 5, 4), [real(3), real(3)])
one("group_norm", "GroupNormalization", (4, 5), [real(4), real(4)], {"num_groups": 2}, opset=21)
for direction, ways in (("forward", 1), ("reverse", 1), ("bidirectional", 2)):
    case("rnn_" + direction, [("RNN", ["x", "w", "r", "b"], ["y"], {"hidden_size": 3, "direction": direction})], (2, 4), {"w": real(ways, 3, 4), "r": real(ways, 3, 3), "b": real(ways, 6)})
    case("gru_" + direction, [("GRU", ["x", "w", "r", "b"], ["y"], {"hidden_size": 3, "direction": direction})], (2, 4), {"w": real(ways, 9, 4), "r": real(ways, 9, 3), "b": real(ways, 18)})
    case("lstm_" + direction, [("LSTM", ["x", "w", "r", "b"], ["y"], {"hidden_size": 3, "direction": direction})], (2, 4), {"w": real(ways, 12, 4), "r": real(ways, 12, 3), "b": real(ways, 24)})
turned = ("Transpose", ["x"], ["t"], {"perm": [1, 0, 2]})  # From rows with steps to steps with rows
case("gru_reset", [turned, ("GRU", ["t", "w", "r", "b"], ["all", "y"], {"hidden_size": 3, "linear_before_reset": 1})], (5, 4), {"w": real(1, 9, 4), "r": real(1, 9, 3), "b": real(1, 18)})
case("lstm_steps", [turned, ("LSTM", ["t", "w", "r", "b", "", "h", "c", "p"], ["all", "last", "y"], {"hidden_size": 3})], (5, 4),
     {"w": real(1, 12, 4), "r": real(1, 12, 3), "b": real(1, 24), "h": real(1, 1, 3), "c": real(1, 1, 3), "p": real(1, 9)})
case("lstm_other", [turned, ("LSTM", ["t", "w", "r"], ["y"], {"hidden_size": 3, "activations": ["HardSigmoid", "Relu", "Tanh"], "clip": 2.0})], (5, 4), {"w": real(1, 12, 4), "r": real(1, 12, 3)})
one("pad_plain", "Pad", (3, 4), [whole(0, 1, 2, 0, 0, 1), np.array(1.5, np.float32)])
one("pad_reflect", "Pad", (4, 5), [whole(0, 2, 1, 0, 1, 3)], {"mode": "reflect"})
one("pad_edge", "Pad", (4, 5), [whole(0, 2, 1, 0, 1, 3)], {"mode": "edge"})
one("pad_less", "Pad", (4, 5), [whole(0, -1, 0, 0, 2, -2)])
one("lower", "Trilu", (4, 5), [np.array(1, np.int64)], {"upper": 0})
one("upper", "Trilu", (4, 5), [np.array(-1, np.int64)])
one("gather_nd", "GatherND", (3, 4), [np.array([[0, 1], [0, 2], [0, 0]], np.int64)])
one("prelu", "PRelu", (3, 4), [real(3, 1)])
one("hard_swish", "HardSwish", (7,))
one("mish", "Mish", (7,))
case("einsum", [("Einsum", ["x", "m"], ["y"], {"equation": "bij,jk->bki"})], (3, 4), {"m": real(4, 2)})
case("einsum_dots", [("Einsum", ["x", "x"], ["y"], {"equation": "...ij,...kj->...ik"})], (3, 4))
case("range", [("Range", ["a", "b", "c"], ["n"], {}), ("Mul", ["x", "n"], ["y"], {})], (5,), {"a": np.array(1, np.float32), "b": np.array(3.4, np.float32), "c": np.array(0.5, np.float32)})
one("attention", "Attention", (4, 6), [real(1, 5, 6), real(1, 5, 6)], {"q_num_heads": 2, "kv_num_heads": 2}, opset=23)
one("attention_mask", "Attention", (4, 6), [real(1, 4, 6), real(1, 4, 6), real(4, 4)], {"q_num_heads": 3, "kv_num_heads": 3}, opset=23)
one("attention_causal", "Attention", (4, 8), [real(1, 4, 4), real(1, 4, 4)], {"q_num_heads": 4, "kv_num_heads": 2, "is_causal": 1, "scale": 0.4}, opset=23)
one("rms_norm", "RMSNormalization", (4, 6), [real(6)], opset=23)

# A small network for pictures
case("pictures", [("Conv", ["x", "w1", "b1"], ["a"], {"pads": [1, 1, 1, 1]}), ("BatchNormalization", ["a", "s", "o", "m", "v"], ["b"], {}), ("Relu", ["b"], ["c"], {}), ("MaxPool", ["c"], ["d"], {"kernel_shape": [2, 2], "strides": [2, 2]}),
                  ("Conv", ["d", "w2"], ["e"], {}), ("GlobalAveragePool", ["e"], ["f"], {}), ("Flatten", ["f"], ["g"], {}), ("Gemm", ["g", "w3", "b3"], ["h"], {}), ("Softmax", ["h"], ["y"], {"axis": 1})], (1, 8, 8),
     {"w1": real(4, 1, 3, 3), "b1": real(4), "s": np.abs(real(4)), "o": real(4), "m": real(4), "v": np.abs(real(4)) + np.float32(0.1), "w2": real(5, 4, 3, 3), "w3": real(5, 3), "b3": real(3)})
# A layer of a transformer, from operators that every version has
case("transformer", [("LayerNormalization", ["x", "s"], ["n"], {}), ("MatMul", ["n", "wq"], ["q"], {}), ("MatMul", ["n", "wk"], ["k"], {}), ("MatMul", ["n", "wv"], ["v"], {}),
                     ("Reshape", ["q", "heads"], ["q1"], {}), ("Reshape", ["k", "heads"], ["k1"], {}), ("Reshape", ["v", "heads"], ["v1"], {}),
                     ("Transpose", ["q1"], ["q2"], {"perm": [0, 2, 1, 3]}), ("Transpose", ["k1"], ["k2"], {"perm": [0, 2, 3, 1]}), ("Transpose", ["v1"], ["v2"], {"perm": [0, 2, 1, 3]}),
                     ("MatMul", ["q2", "k2"], ["p"], {}), ("Div", ["p", "root"], ["p1"], {}), ("Softmax", ["p1"], ["p2"], {"axis": -1}), ("MatMul", ["p2", "v2"], ["o"], {}),
                     ("Transpose", ["o"], ["o1"], {"perm": [0, 2, 1, 3]}), ("Reshape", ["o1", "back"], ["o2"], {}), ("Add", ["x", "o2"], ["r"], {}), ("ReduceMean", ["r", "axis"], ["y"], {"keepdims": 0})], (5, 8),
     {"s": real(8), "wq": real(8, 8), "wk": real(8, 8), "wv": real(8, 8), "heads": whole(0, 0, 2, 4), "root": np.array(2, np.float32), "back": whole(0, 0, 8), "axis": whole(1)})

with open("networks.txt", "w", newline="\n") as file:
    file.write("\n".join(lines) + "\n")
print(len(lines), "networks")

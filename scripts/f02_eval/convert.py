from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys

import numpy as np
import onnx
import onnxruntime as ort
import torch

sys.path.insert(0, "/inputs/upstream")
from model.Model import ASD_Model

original = Path("/inputs/upstream/weight/pretrain_AVA_CVPR.model")
if hashlib.sha256(original.read_bytes()).hexdigest() != "d44bc3ea7baa8e0946fa3921311714a630ed8b90a1928fab0dbe30d918909317":
    raise ValueError("Unexpected Light-ASD checkpoint digest")

class Score(torch.nn.Module):
    def __init__(self, weights):
        super().__init__()
        self.model = ASD_Model()
        self.model.load_state_dict({k.removeprefix("model."): v for k, v in weights.items() if k.startswith("model.")}, strict=True)
        self.classifier = torch.nn.Linear(128, 2)
        self.classifier.load_state_dict({k.removeprefix("lossAV.FC."): v for k, v in weights.items()
                                         if k.startswith("lossAV.FC.")}, strict=True)
    def forward(self, audio, face):
        out, _ = self.model(audio, face)
        return self.classifier(out)

if __name__ == "__main__":
    torch.set_num_threads(4)
    checkpoint = torch.load(original, map_location="cpu", weights_only=True)
    model = Score({k.removeprefix("module."): v for k, v in checkpoint.items()}).eval()
    original_model = deepcopy(model)
    # PyTorch accepts MaxPool3d on a rank-4 unbatched tensor. The first
    # pooling dimension is identity here. ONNX requires the rank to match,
    # so use the equal max pool over the final two dimensions.
    for name in ("pool1", "pool2"):
        pool = getattr(model.model.audioEncoder, name)
        if (pool.kernel_size, pool.stride, pool.padding) != ((1, 1, 3), (1, 1, 2), (0, 0, 1)):
            raise ValueError("Unexpected pooling geometry")
        setattr(model.model.audioEncoder, name, torch.nn.MaxPool2d((1, 3), (1, 2), (0, 1), dilation=(1, 1)))
    gen = np.random.default_rng(20)
    output = Path("/output/light-asd-ava-25fps.onnx")
    with torch.inference_mode():
        audio = torch.from_numpy(gen.normal(0, 1, (1, 200, 13)).astype(np.float32))
        frames = torch.from_numpy(gen.integers(0, 256, (1, 50, 112, 112)).astype(np.float32))
        torch.onnx.export(model, (audio, frames), output, dynamo=False, opset_version=17,
                          input_names=["mfcc", "face"], output_names=["logits"],
                          dynamic_axes={"mfcc": {1: "audio_frames"}, "face": {1: "video_frames"},
                                        "logits": {0: "video_frames"}})
        graph = onnx.load(output)
        corrections = 0
        for node in graph.graph.node:
            if node.op_type != "MaxPool":
                continue
            attrs = {attribute.name: attribute for attribute in node.attribute}
            dimensions = len(attrs["kernel_shape"].ints)
            values = attrs["dilations"].ints
            if len(values) != dimensions:
                if any(value != 1 for value in values):
                    raise ValueError("Unexpected ONNX dimension")
                del values[:]
                values.extend([1] * dimensions)
                corrections += 1
        onnx.save(graph, output)
        onnx.checker.check_model(output, full_check=True)
        session = ort.InferenceSession(str(output), providers=["CPUExecutionProvider"])
        results = []
        for n in (25, 50, 100, 150):
            a = gen.normal(0, 1, (1, n * 4, 13)).astype(np.float32)
            v = gen.integers(0, 256, (1, n, 112, 112)).astype(np.float32)
            actual, = session.run(None, {"mfcc": a, "face": v})
            expected = original_model(torch.from_numpy(a), torch.from_numpy(v)).numpy()
            np.testing.assert_allclose(actual, expected, atol=5e-5, rtol=5e-5)
            results.append({"frames": n, "max_abs_logit_error": float(np.max(np.abs(actual - expected)))})
    print(json.dumps({"sha256": hashlib.sha256(output.read_bytes()).hexdigest(), "bytes": output.stat().st_size,
                      "torch": torch.__version__, "onnx": onnx.__version__,
                      "onnxruntime": ort.__version__, "parity": results}, indent=2))

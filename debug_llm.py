import torch
from transformers import AutoTokenizer, AutoModelForCausalLM, GenerationConfig

model_id = "deepseek-ai/deepseek-coder-1.3b-instruct"
tok = AutoTokenizer.from_pretrained(model_id, trust_remote_code=True)
model = AutoModelForCausalLM.from_pretrained(
    model_id, dtype=torch.float16, device_map="auto", trust_remote_code=True
)

prompt = (
    "You are a security expert. Find cryptographic issues in the code below and return JSON only.\n\n"
    "CODE:\nSECRET_KEY = b'hardcoded_key_16'\nimport hashlib\nhashlib.md5(b'data').hexdigest()\n\n"
    "Return JSON: {\"vulnerabilities\": [{\"type\": \"...\", \"line_number\": 1, \"severity\": \"CRITICAL\", "
    "\"description\": \"...\", \"remediation\": \"...\", \"cwe_id\": \"CWE-321\"}], "
    "\"summary\": {\"total_vulnerabilities\": 1, \"critical_count\": 1, \"analysis_status\": \"success\"}}\n\nJSON:\n"
)

inputs = tok(prompt, return_tensors="pt").to(model.device)
print("Input tokens:", inputs.input_ids.shape[1])

out = model.generate(
    **inputs,
    generation_config=GenerationConfig(
        max_new_tokens=512,
        do_sample=False,
        pad_token_id=tok.eos_token_id,
        eos_token_id=tok.eos_token_id,
    ),
)
new_tokens = out[0][inputs.input_ids.shape[1]:]
print("New tokens generated:", len(new_tokens))
result = tok.decode(new_tokens, skip_special_tokens=True)
with open("debug_raw_output.txt", "w", encoding="utf-8") as f:
    f.write(result)
print("Output written to debug_raw_output.txt")

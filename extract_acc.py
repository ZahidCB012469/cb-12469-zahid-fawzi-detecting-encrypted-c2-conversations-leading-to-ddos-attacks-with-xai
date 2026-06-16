import json
with open('/home/ioht22/contiki-ng/FYP/train_fair_balanced_rf.ipynb') as f:
    nb = json.load(f)
for cell in nb['cells']:
    for output in cell.get('outputs', []):
        if 'text' in output:
            text = ''.join(output['text'])
            if 'classification_report' in text or 'precision' in text or 'Accuracy' in text or '---' in text:
                print(text)

import re
import urllib.request
import urllib.parse
import json
import difflib
import time

filepath = '/home/ioht22/contiki-ng/FYP/final paper/thesis.md'
with open(filepath, 'r') as f:
    content = f.read()

ref_split_idx = content.find('\n# References\n')
if ref_split_idx == -1:
    print("Could not find '# References'")
    exit(1)

main_text = content[:ref_split_idx + len('\n# References\n')]
refs_text = content[ref_split_idx + len('\n# References\n'):]

ref_blocks = [r.strip() for r in refs_text.split('\n\n') if r.strip()]

def fetch_doi(title):
    url = f"https://api.crossref.org/works?query.title={urllib.parse.quote(title)}&select=title,DOI&rows=1"
    req = urllib.request.Request(url, headers={'User-Agent': 'mailto:test@example.com'})
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode('utf-8'))
            items = data.get('message', {}).get('items', [])
            if items:
                result_title = items[0].get('title', [''])[0]
                doi = items[0].get('DOI', '')
                
                # Check similarity
                sim = difflib.SequenceMatcher(None, title.lower(), result_title.lower()).ratio()
                if sim > 0.8 and doi:
                    return f"https://doi.org/{doi}"
    except Exception as e:
        print(f"Error for '{title[:30]}...': {e}")
    return None

new_blocks = []
found_count = 0

for ref in ref_blocks:
    # If DOI is already there, skip
    if 'doi.org' in ref.lower():
        new_blocks.append(ref)
        continue
    
    # Extract title
    # usually inside 'Title'
    match = re.search(r"'\s*(.+?)\s*'", ref)
    if match:
        title = match.group(1)
        # remove trailing commas or quotes
        title = title.rstrip(',').rstrip('.').strip()
        
        doi = fetch_doi(title)
        if doi:
            # Append DOI
            if not ref.endswith('.'):
                ref += '.'
            ref += f" {doi}"
            found_count += 1
            print(f"Found DOI: {doi} for '{title[:40]}...'")
        else:
            print(f"No DOI found for '{title[:40]}...'")
        
        time.sleep(0.1) # Be nice to the API
    else:
        new_blocks.append(ref)
        continue
    new_blocks.append(ref)

print(f"\nFound DOIs for {found_count} references.")

new_content = main_text + '\n\n'.join(new_blocks) + '\n'

with open(filepath, 'w') as f:
    f.write(new_content)

"""Back up and stage local technology unlock additions without changing the game."""
from pathlib import Path
from datetime import datetime, timezone
import copy, hashlib, json, re, xml.etree.ElementTree as ET

OUT = Path(__file__).resolve().parent
ROOT = Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
SOURCE = ROOT / 'ProjectDatas/GameData.grdb'
NS = 'http://schemas.datacontract.org/2004/07/GameRiver'
def q(tag): return '{' + NS + '}' + tag
def sha(data): return hashlib.sha256(data).hexdigest()
def semantic(node):
    text = node.text if node.text and node.text.strip() else None
    tail = node.tail if node.tail and node.tail.strip() else None
    return node.tag, sorted(node.attrib.items()), text, tail, [semantic(c) for c in node]

original = SOURCE.read_bytes()
root = ET.fromstring(original)
expected = copy.deepcopy(root)
containers = expected.findall('.//' + q('unlockedTechDatas'))
assert len(containers) == 1, 'Unexpected unlock save structure'
container = containers[0]
records = {int(e.find(q('id')).text):e for e in container}
assert len(records) == len(container), 'Duplicate unit unlock records'
config = json.loads((OUT/'ConfigDataContainer.json').read_text(encoding='utf8'))
changes = []
for card in config['cardDatas']:
    record = records.get(card['id'])
    assert record is not None, f'Missing unit unlock record: {card["id"]}'
    technologies = record.find(q('unlockedTechnologies'))
    assert technologies is not None
    current = {int(e.find(q('Value')).text) for e in technologies}
    required = list(dict.fromkeys(card['technologies'] + card.get('manualUnlockTeches', [])))
    missing = [tech for tech in required if tech not in current]
    if missing:
        changes.append(dict(unit_id=card['id'], added=missing))
        for tech in missing:
            item = ET.SubElement(technologies, q('SerializeInt'))
            ET.SubElement(item, q('Value')).text = str(tech)
assert changes, 'All listed technologies are already unlocked in the local save'
change_map = {c['unit_id']:c['added'] for c in changes}
section_pattern = rb'<unlockedTechDatas\b[^>]*>.*?</unlockedTechDatas>'
matches = list(re.finditer(section_pattern, original, re.S))
assert len(matches) == 1
section = matches[0]
seen = set()
def patch_record(match):
    block = match.group(0)
    unit_id = int(re.search(rb'<id>(\d+)</id>', block).group(1))
    if unit_id not in change_map: return block
    assert unit_id not in seen
    seen.add(unit_id)
    addition = b''.join(
        b'            <SerializeInt>\r\n              <Value>' + str(tech).encode() +
        b'</Value>\r\n            </SerializeInt>\r\n' for tech in change_map[unit_id])
    closing = b'          </unlockedTechnologies>'
    assert block.count(closing) == 1, 'Unexpected formatting in changed unlock record'
    return block.replace(closing, addition + closing)

modified_section = re.sub(rb'<UnitUnlockedTechData>.*?</UnitUnlockedTechData>', patch_record,
                          section.group(0), flags=re.S)
assert seen == set(change_map)
modified = original[:section.start()] + modified_section + original[section.end():]
decoded = ET.fromstring(modified)
assert semantic(decoded) == semantic(expected), 'Unrelated XML data changed'
for card in config['cardDatas']:
    record = next(e for e in decoded.find('.//' + q('unlockedTechDatas'))
                  if int(e.find(q('id')).text) == card['id'])
    owned = {int(e.text) for e in record.findall('.//' + q('Value'))}
    assert set(card['technologies'] + card.get('manualUnlockTeches', [])).issubset(owned)

stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
run = OUT / 'offline-tech-unlocks' / stamp
backup = run/'backup/GameData.grdb'
staged = run/'staged/GameData.grdb'
backup.parent.mkdir(parents=True, exist_ok=False)
staged.parent.mkdir(parents=True, exist_ok=False)
backup.write_bytes(original)
staged.write_bytes(modified)
assert backup.read_bytes() == original
assert staged.read_bytes() == modified
assert SOURCE.read_bytes() == original, 'Save changed during staging'
manifest = dict(run=str(run), source=str(SOURCE), backup=str(backup), staged=str(staged),
    original_sha256=sha(original), modified_sha256=sha(modified),
    level0_sha256=sha((ROOT/'Mechabellum_Data/level0').read_bytes()),
    unit_definitions_checked=len(config['cardDatas']), changed_units=len(changes),
    technology_unlocks_added=sum(len(c['added']) for c in changes), changes=changes,
    validation='Only missing local unlockedTechnologies entries added; all other save data preserved.',
    installed=False, in_game_tested=False)
(run/'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf8')
(OUT/'latest-offline-unlocks.json').write_text(json.dumps(manifest, indent=2), encoding='utf8')
print(json.dumps(manifest, indent=2))

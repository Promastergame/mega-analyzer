"""Prepare the isolated cloud API without deploying or changing the site repo."""
from pathlib import Path
import hashlib
import json
import shutil
import tempfile
from generated_output import publish_generated, validate_output

root=Path(__file__).resolve().parents[1]
source=root/'web/site-check'

def stage(output: Path = root/'.tmp/site-check-cloud-api', source: Path = source) -> None:
    output = validate_output(output, root)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.mega-api-', dir=output.parent) as folder:
        staging = Path(folder)
        shutil.copytree(source/'functions',staging/'netlify/functions',dirs_exist_ok=True)
        for name in ('package.json','package-lock.json'):
            shutil.copyfile(source/name,staging/name)
        (staging/'public').mkdir(exist_ok=True)
        (staging/'public/index.html').write_text('<!doctype html><meta charset="utf-8"><title>Website inspection API</title>Website inspection API\n',encoding='utf-8')
        (staging/'netlify.toml').write_text('[build]\n  publish = "public"\n\n[functions]\n  directory = "netlify/functions"\n  node_bundler = "esbuild"\n  external_node_modules = ["@sparticuz/chromium", "puppeteer-core"]\n',encoding='utf-8')
        (staging/'.gitignore').write_text('node_modules/\n.netlify/\n',encoding='utf-8')
        digest=hashlib.sha256()
        for path in sorted((staging/'netlify/functions').rglob('*.mjs')):
            digest.update(path.relative_to(staging).as_posix().encode()+b'\0'+path.read_bytes())
        (staging/'backend-info.json').write_text(json.dumps({'functions_sha256':digest.hexdigest(),'scope':'isolated API; no analyzer UI or file-analysis engine'},indent=2)+'\n',encoding='utf-8')
        publish_generated(staging, output, ('netlify/functions', 'public'), 'backend-info.json')
    print(f'Cloud API staged locally at {output}. No deployment was performed.')


if __name__ == '__main__':
    stage()

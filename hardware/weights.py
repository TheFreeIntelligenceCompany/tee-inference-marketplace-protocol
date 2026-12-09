"""Inventory remote checkpoint metadata at immutable revisions. No weight downloads."""
import json
import urllib.request

revisions = {
    'DeepSeek-V4.1-Flash': '314113f8a7dadb388215396ba5fbee2c610a04d6',
    'DeepSeek-V4.1-Flash-1017': '08c8657f02291e11b6f6b63e0e16014f8e748518',
}


def inventory(model, revision):
    url = f'https://huggingface.co/api/models/deepseek-ai/{model}/revision/{revision}?blobs=true'
    with urllib.request.urlopen(url, timeout=30) as response:
        data = json.load(response)
    if data['sha'] != revision:
        raise ValueError('revision mismatch')
    files = [dict(name=f['rfilename'], bytes=f['size'], sha256=f['lfs']['sha256'])
             for f in data['siblings'] if f['rfilename'].endswith('.safetensors')]
    index_url = f'https://huggingface.co/deepseek-ai/{model}/resolve/{revision}/model.safetensors.index.json'
    with urllib.request.urlopen(index_url, timeout=30) as response:
        expected = set(json.load(response)['weight_map'].values())
    if expected != {f['name'] for f in files} or not expected:
        raise ValueError('shards disagree with tensor index')
    return dict(model=model, revision=revision, bytes=sum(f['bytes'] for f in files),
                shards=sorted(files, key=lambda f:f['name']))


if __name__ == '__main__':
    print(json.dumps([inventory(m,r) for m,r in revisions.items()], indent=2))

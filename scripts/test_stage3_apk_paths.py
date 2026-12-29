import json
from pathlib import Path
import tempfile
import unittest
from stage3_apk_paths import resolve

class PathsTest(unittest.TestCase):
    def test_exact_and_negative(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            module = root / 'android-suite/notes'
            out = module / 'build/outputs/apk/offline/debug'
            out.mkdir(parents=True)
            apk = out / 'notes-offline-debug.apk'
            apk.write_bytes(b'fixture')
            manifest = module / 'build/intermediates/merged_manifest/offlineDebug/process/AndroidManifest.xml'
            manifest.parent.mkdir(parents=True)
            manifest.write_text('<manifest/>')
            metadata=out/'output-metadata.json'
            good={'applicationId':'app.acloudroid.suite.notes','variantName':'offlineDebug','elements':[{'outputFile':apk.name}]}
            metadata.write_text(json.dumps(good))
            self.assertEqual(resolve(root,'notes','offlineDebug'),(apk,manifest))
            for wrong in [
                {**good,'applicationId':'app.acloudroid.suite.contacts'},
                {**good,'elements':[{'outputFile':'../other.apk'}]},
                {**good,'elements':[]},
                {**good,'variantName':'liveDebug'}]:
                metadata.write_text(json.dumps(wrong))
                with self.assertRaises(ValueError):
                    resolve(root,'notes','offlineDebug')
            metadata.write_text(json.dumps(good))
            (out/'stale.apk').write_bytes(b'stale')
            with self.assertRaises(ValueError):
                resolve(root,'notes','offlineDebug')

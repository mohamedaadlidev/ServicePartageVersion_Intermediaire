"""Run pytest and save its unmodified actual output to docs/resultats_tests_reels.txt."""
import subprocess
import sys
from pathlib import Path
root=Path(__file__).resolve().parents[1]
proc=subprocess.run([sys.executable,'-m','pytest','-v','tests'],cwd=root,stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,text=True)
out=root/'docs'/'resultats_tests_reels.txt'
out.write_text(proc.stdout,encoding='utf-8')
print(proc.stdout)
print('\nRapport sauvegardé dans :',out)
sys.exit(proc.returncode)

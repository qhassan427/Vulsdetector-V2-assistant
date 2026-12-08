import os,sys,time,subprocess,shutil
if '--version' in sys.argv:
 raise SystemExit(subprocess.call([shutil.which('semgrep'), '--version']))
print('{invalid scanner json')

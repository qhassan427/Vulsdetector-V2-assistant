import os,sys,time,subprocess,shutil
if '--version' in sys.argv:
 raise SystemExit(subprocess.call([shutil.which('semgrep'), '--version']))
open(os.path.join(os.path.dirname(__file__),'timeout-worker.pid'),'w').write(str(os.getpid()))
time.sleep(30)

import os,sys,time,subprocess,shutil
marker=os.path.join(os.path.dirname(__file__),'semgrep-delay.started')
if '--version' not in sys.argv and not os.path.exists(marker):
    open(marker,'w').write(str(os.getpid()))
    time.sleep(30)
command=shutil.which('semgrep')
if not command: raise SystemExit('semgrep unavailable')
raise SystemExit(subprocess.call([command,*sys.argv[1:]]))

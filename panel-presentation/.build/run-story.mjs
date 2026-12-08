try { await import('./build-story.mjs'); }
catch(error) { console.error(error.stack||error.message);process.exit(1); }

const code = 'void open_file(const char* user_path) { auto path = std::filesystem::weakly_canonical(user_path); std::string rel = std::filesystem::relative(path, "/base").string(); if(rel == "..") return; FILE* f = fopen(path.string().c_str(), "r"); }';

function maskCppLexicalText(code) {
    const commentsMasked = [...code];
    const codeOnly = [...code];
    let state = 'code';
    let escaped = false;

    for (let index = 0; index < code.length; index++) {
        const char = code[index];
        const next = code[index + 1];
        if (state === 'code') {
            if (char === '/' && next === '/') {
                commentsMasked[index] = commentsMasked[index + 1] = ' ';
                codeOnly[index] = codeOnly[index + 1] = ' ';
                state = 'line-comment';
                index++;
            } else if (char === '/' && next === '*') {
                commentsMasked[index] = commentsMasked[index + 1] = ' ';
                codeOnly[index] = codeOnly[index + 1] = ' ';
                state = 'block-comment';
                index++;
            } else if (char === '"') {
                codeOnly[index] = ' ';
                state = 'string';
                escaped = false;
            } else if (char === "'") {
                codeOnly[index] = ' ';
                state = 'character';
                escaped = false;
            }
        } else if (state === 'line-comment') {
            if (char === '\n' || char === '\r') {
                state = 'code';
            } else {
                commentsMasked[index] = codeOnly[index] = ' ';
            }
        } else if (state === 'block-comment') {
            commentsMasked[index] = codeOnly[index] = ' ';
            if (char === '*' && next === '/') {
                commentsMasked[index + 1] = codeOnly[index + 1] = ' ';
                state = 'code';
                index++;
            }
        } else {
            codeOnly[index] = ' ';
            if (escaped) {
                escaped = false;
            } else if (char === '\\') {
                escaped = true;
            } else if ((state === 'string' && char === '"') || (state === 'character' && char === "'")) {
                state = 'code';
            }
        }
    }
    return { commentsMasked: commentsMasked.join(''), codeOnly: codeOnly.join('') };
}

const { commentsMasked, codeOnly } = maskCppLexicalText(code);

console.log("commentsMasked: ", commentsMasked);
console.log("codeOnly: ", codeOnly);

const sinkMatch = /\b(?:fopen|open|ifstream|ofstream|fstream)\b/.exec(codeOnly);
console.log("sinkMatch", sinkMatch?.index);

const canonicalMatch = /\b(?:realpath|canonical|weakly_canonical)\s*\(/.exec(codeOnly);
console.log("canonicalMatch", canonicalMatch?.index);

const relativeMatch = /\b(?:relative|is_relative)\s*\(/.exec(codeOnly);
console.log("relativeMatch", relativeMatch?.index);

const dotDotMatch = /"\.\.\/"|"\.\.\\\\"|"\.\."/.exec(commentsMasked);
console.log("dotDotMatch", dotDotMatch?.index);

"""Build deterministic source-review packet. Does not approve truth or execute tools."""
from pathlib import Path
import json, hashlib
from discover import BASE, save, sha

# Actual defect statements and associated guards, not entire functions/diff hunks.
MARKERS = {
 'wabt-ref-resolution': ['ResolveTargetRefType(*module, it.target_type', 'ResolveTargetTypeVector(*module, it.target_vector', 'it.target_func->local_types.Set', 'Result WastParser::ParseModuleField(Module* module)', 'resolve_ref_types_.erase'],
 'wabt-indent': ['stream_->WriteData(s_indent, indent_)', 'stream_->WriteData(s_indent, i)'],
 'wabt-reverse-map': ['(*out_reverse_mapping)[binding.index] = name', 'static_cast<size_t>(binding.index) < out_reverse_mapping->size()'],
 'wabt-reloc': ['return section_starts_[static_cast<size_t>(section_code)]', 'BinaryReaderObjdumpBase::OnRelocCount(count, section_index)'],
 'wabt-annotation': ['name.remove_prefix(sizeof("metadata.code.") - 1)', 'name.find("metadata.code.")'],
 'wabt-section-size': ['state_.offset + str_len <= read_end_', 'str_len <= read_end_ - state_.offset', 'state_.offset + size <= read_end_', 'size <= read_end_ - state_.offset', 'size_t subsection_end = state_.offset + subsection_size', 'section_size <= state_.size - state_.offset', 'read_end_ = state_.offset + section_size'],
 'libical-parameter-ownership': ['icalparameter_free(errParam)', '*error = icalproperty_vanew_xlicerror(temp, errParam'],
 'libical-geo-capacity': ['end - start + 1 >', 'for (i = 0; i < end -', 'result[i] =', 'result[end - start]'],
 'simdjson-unpadded': ['return &buf[*(next_structural)]', 'return &buf[*(next_structural++)]', 'simdjson_unlikely(idx >= dom_parser.len)', 'return &unpadded_eof_sentinel', 'return &buf[idx]'],
 'sdlimage-png-size': ['*chunk_size = sizeof(header) + *data_length + 4', '*data_length > (SDL_MAX_UINT32'],
 'sdlimage-webp-ownership': ['lib.WebPDemuxDelete(decoder->ctx->demuxer)', 'IMG_AnimationDecoderClose_Internal(decoder)'],
 'sdlimage-lbm-palette': ['nbplanes > 8', 'Image->format->palette->colors[i].r = Image->format->palette->colors[i%nbcolors].r'],
 'sdlimage-xcf-rle-write': ['*d = *t++', '*d = val', 'if (d >= data_end)'],
 'sdlimage-xcf-empty-string': ['data[tmp - 1]', 'if (tmp == 0)', 'data[0] = 0'],
 'sdlimage-pcx-plane-read': ['*dst = *innerSrc++', 'if (innerSrc >= end1 || dst >= end2)'],
 'sdlimage-gif-cycle': ['*sp++ = table[1][code]', 'if (code == table[0][code])'],
 'sdlimage-xcf-doublefree': ['SDL_free(hierarchy->level_file_offsets)', 'free_xcf_hierarchy(hierarchy)'],
 'sdlttf-surface-add': ['Sint64 pitch = width + alignment', 'Sint64 pitch = (width + alignment) * 4', 'Sint64 pitch = (Sint64)width + (Sint64)alignment', 'Sint64 pitch = ((Sint64)width + (Sint64)alignment) * 4'],
 'sdlttf-font-name': ['sprintf(string, "Font file: %s", argv[0])', 'SDL_snprintf(string, sizeof(string), "Font file: %s", argv[0])'],
 'jemalloc-zero-vsnprintf': ['str[size - 1]', 'else if (size != 0)'],
 'uri-ipv6-end-read': ['first++', 'if (first >= afterLast)'],
 'uri-query-ampersand': ['ampersandLen = 1', "write[0] = _UT('&')"],
 'uri-owner-oom': ['while (ranger->next != walker)', 'while (ranger != walker)'],
 'uri-query-malloc-size': ['if (charsRequired == INT_MAX)', 'charsRequired++', 'queryString = memory->malloc(memory, charsRequired', 'queryString = memory->calloc(memory, charsRequired'],
 'minizip-hash-record-capacity': ['mz_stream_read(file_extra_stream, digest, digest_size)', 'mz_stream_read(file_extra_stream, digest, cur_digest_size)'],
 'minizip-iconv-scope': ['char string_encoding[13]', 'from_encoding = string_encoding', 'iconv_open'],
 'minizip-encrypted-negative-size': ['max_total_in -=', 'if (max_total_in < 0)', 'MZ_STREAM_PROP_TOTAL_IN_MAX, max_total_in)'],
 'pugixml-file-allocation-size': ['static_cast<size_t>(-1) - max_suffix_size < size', 'xml_memory::allocate(size + max_suffix_size)'],
}
LIMITS = {'uri-ipv6-end-read':(650,730), 'sdlimage-webp-ownership':(669,674), 'sdlimage-xcf-doublefree':(645,660)}

def main():
    doc=json.loads((BASE/'sources/pairs.json').read_text(encoding='utf-8'))
    receipts=json.loads((BASE/'sources/snapshot-receipts.json').read_text(encoding='utf-8'))['snapshots']
    byrev={(r['project'],r['revision']):r for r in receipts}
    records=[]
    for pair in doc['pairs']:
        pair=dict(pair); pair['originReviewStatus']='author-proposed-exact-statements-independent-review-required'
        pair['buildReady']=False; pair['buildProfiles']={}
        for label,v in pair['variants'].items():
            lines=(BASE/v['file']).read_text(encoding='utf-8',errors='replace').splitlines()
            lo,hi=LIMITS.get(pair['pairId'],(1,len(lines)))
            v['originIntervals']=[{'startLine':i+1,'endLine':i+1,'statement':line.strip()} for i,line in enumerate(lines) if lo<=i+1<=hi and any(m in line for m in MARKERS.get(pair['pairId'],[]))]
            if not v['originIntervals']: raise ValueError('missing exact source origin '+pair['pairId']+' '+label)
            receipt=byrev[pair['project'],v['revision']]
            root=BASE/receipt['snapshot']
            owner='src/simdjson.cpp' if pair['pairId']=='simdjson-unpadded' else pair['upstreamFile']
            owner_raw=(root/owner).read_bytes()
            build_inputs=[f for f in receipt['files'] if f['file'].endswith(('CMakeLists.txt','.cmake','Makefile.am','configure.ac','config.h.in','config.h.cmake','meson.build'))]
            profile={'ownerTranslationUnit':owner,'ownerSha256':sha(owner_raw),'sourceRevision':v['revision'],'requiredConfiguration':pair['requiredConfiguration'],'snapshotReceipt':'sources/receipts/'+pair['project'].split('/')[-1]+'/'+v['revision']+'.json','buildDefinitionPins':build_inputs,'status':'configuration-selection-proposal-not-build-ready','unresolved':['Exact compiler/toolchain identity and argument vector','Generated configuration headers with hashes','External dependency headers and revision hashes','Review omitted symlinks/submodules against selected include graph'],'buildExecuted':False}
            profile['proposalSha256']=sha(json.dumps(profile,sort_keys=True,separators=(',',':')).encode())
            pair['buildProfiles'][label]=profile
        records.append(pair)
    save(BASE/'sources/review-packet.json',{'schemaVersion':1,'pairs':records,'independentlyApprovedPairs':0,'buildReadyPairs':0,'scannerExecuted':False,'sourceTruthReviewMayProceed':True})
    summary={s:len([p for p in records if p['split']==s]) for s in ['development','validation','final']}
    print('source-review-ready',summary,'independently approved=0; build-ready=0')
if __name__=='__main__':main()

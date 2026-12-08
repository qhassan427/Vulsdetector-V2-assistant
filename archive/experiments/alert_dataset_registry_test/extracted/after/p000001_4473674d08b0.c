void igraph_i_graphml_attribute_data_finish(struct igraph_i_graphml_parser_state *state) {
  const char *key=fromXmlChar(state->data_key);
  igraph_attribute_elemtype_t type=state->data_type;
  igraph_trie_t *trie=0;
  igraph_vector_ptr_t *ptrvector=0;
  igraph_i_graphml_attribute_record_t *graphmlrec;
  igraph_attribute_record_t *rec;
  long int recid, id=0;
  int ret;
  
  switch (type) {
  case IGRAPH_ATTRIBUTE_GRAPH:
    trie=&state->g_names;
    ptrvector=&state->g_attrs;
    id=0;
    break;
  case IGRAPH_ATTRIBUTE_VERTEX:
    trie=&state->v_names;
    ptrvector=&state->v_attrs;
    id=state->act_node;
    break;
  case IGRAPH_ATTRIBUTE_EDGE:
    trie=&state->e_names;
    ptrvector=&state->e_attrs;
    id=igraph_vector_size(&state->edgelist)/2-1; /* hack */
    break;
  default:
    /* impossible */
    break;
  }

  if (key == 0) {
    /* no key specified, issue a warning */
    igraph_warningf(
        "missing attribute key in a <data> tag, ignoring attribute",
        __FILE__, __LINE__, 0,
        key
    );
    igraph_Free(state->data_char);
    return;
  }

  igraph_trie_check(trie, key, &recid);
  if (recid < 0) {
    /* no such attribute key, issue a warning */
    igraph_warningf(
        "unknown attribute key '%s' in a <data> tag, ignoring attribute",
        __FILE__, __LINE__, 0,
        key
    );
    igraph_Free(state->data_char);
    return;
  }
   
  graphmlrec=VECTOR(*ptrvector)[recid];
  rec=&graphmlrec->record;

  switch (rec->type) {
    igraph_vector_bool_t *boolvec;
    igraph_vector_t *vec;
    igraph_strvector_t *strvec;
    long int s, i;
    const char* strvalue;
  case IGRAPH_ATTRIBUTE_BOOLEAN:
    boolvec=(igraph_vector_bool_t *)rec->value;
    s=igraph_vector_bool_size(boolvec);
    if (id >= s) {
      ret=igraph_vector_bool_resize(boolvec, id+1);
      if (ret) {
        RETURN_GRAPHML_PARSE_ERROR_WITH_CODE(state, "Cannot parse GraphML file", ret);
      }
      for (i=s; i<id; i++) {
	VECTOR(*boolvec)[i] = graphmlrec->default_value.as_boolean;
      }
    }
    VECTOR(*boolvec)[id] = igraph_i_graphml_parse_boolean(state->data_char,
	graphmlrec->default_value.as_boolean);
    break;
  case IGRAPH_ATTRIBUTE_NUMERIC:
    vec=(igraph_vector_t *)rec->value;
    s=igraph_vector_size(vec);
    if (id >= s) {
      ret=igraph_vector_resize(vec, id+1);
      if (ret) {
        RETURN_GRAPHML_PARSE_ERROR_WITH_CODE(state, "Cannot parse GraphML file", ret);
      }
      for (i=s; i<id; i++) {
	VECTOR(*vec)[i] = graphmlrec->default_value.as_numeric;
      }
    }
    VECTOR(*vec)[id] = igraph_i_graphml_parse_numeric(state->data_char,
	graphmlrec->default_value.as_numeric);
    break;
  case IGRAPH_ATTRIBUTE_STRING:
    strvec=(igraph_strvector_t *)rec->value;
    s=igraph_strvector_size(strvec);
    if (id >= s) {
      ret=igraph_strvector_resize(strvec, id+1);
      if (ret) {
        RETURN_GRAPHML_PARSE_ERROR_WITH_CODE(state, "Cannot parse GraphML file", ret);
      }
      strvalue = graphmlrec->default_value.as_string;
      for (i=s;i<id;i++) {
	igraph_strvector_set(strvec, i, strvalue);
      }
    }
    if (state->data_char) {
      strvalue = state->data_char;
    } else {
      strvalue = graphmlrec->default_value.as_string;
    }
    ret=igraph_strvector_set(strvec, id, strvalue);
    if (ret) {
      RETURN_GRAPHML_PARSE_ERROR_WITH_CODE(state, "Cannot parse GraphML file", ret);
    }
    break;
  default:
    break;
  }

  if (state->data_char) {
    igraph_Free(state->data_char);
  }
}

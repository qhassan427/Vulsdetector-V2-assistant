# BATCH-03 — `recastnavigation/recastnavigation` (25 Alerts — PROVISIONAL_PRE_CALIBRATION)

> [!CAUTION]
> **PROVISIONAL_PRE_CALIBRATION**: Do **NOT** start human annotation on this held-out batch until the 25-alert calibration pilot (`CAL-01`..`CAL-25`) completes and the final rubric/freeze manifest is approved.

- **Repository & Pinned Revision**: `recastnavigation/recastnavigation` at `9f4ce64458dfae86e1239c525ddc219c4e9e06f1` (`9f4ce64`)
- **Quota Realization**: `25 / 25` (L2 unique families: `82`)
- **Build Context & Limitations**: CMake compile_commands.json generated natively (30 translation-unit entries). Demo UI (RecastDemo/), Tests/, and Docs/ excluded by protocol.
- **Review Rubric & Options**: Classify every row as `true_alert`, `false_alarm`, or `insufficient_evidence` using [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](../../../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md). Never guess when caller/build invariants are missing.

---
## HLD-031 — `DebugUtils/Source/DetourDebugDraw.cpp:98` (`CPP`)
- **Enclosing Function**: `drawPolyBoundaries` | **Card SHA-256**: `cc5a8f645811c90929f45890b14522dc4af9db9d2ca473a55b487a370f9f15df`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DebugUtils/Include -I<repo>/Recast/Include -I<repo>/Detour/Include -I<repo>/DetourTileCache/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DebugUtils.dir/Source/DetourDebugDraw.cpp.o -c <repo>/DebugUtils/Source/DetourDebugDraw.cpp`
- **Top File Includes**: `#include "DebugDraw.h"`, `#include "DetourDebugDraw.h"`, `#include "DetourNavMesh.h"`, `#include "DetourCommon.h"`, `#include "DetourNode.h"`

### Source Context (lines 40-118; `>` marks flagged lines 98-98)
```cpp
    40 | static void drawPolyBoundaries(duDebugDraw* dd, const dtMeshTile* tile,
    41 | 							   const unsigned int col, const float linew,
    42 | 							   bool inner)
    43 | {
    44 | 	static const float thr = 0.01f*0.01f;
    45 | 
    46 | 	dd->begin(DU_DRAW_LINES, linew);
    47 | 
    48 | 	for (int i = 0; i < tile->header->polyCount; ++i)
    49 | 	{
    50 | 		const dtPoly* p = &tile->polys[i];
    51 | 		
    52 | 		if (p->getType() == DT_POLYTYPE_OFFMESH_CONNECTION) continue;
    53 | 		
    54 | 		const dtPolyDetail* pd = &tile->detailMeshes[i];
    55 | 		
    56 | 		for (int j = 0, nj = (int)p->vertCount; j < nj; ++j)
    57 | 		{
    58 | 			unsigned int c = col;
    59 | 			if (inner)
    60 | 			{
    61 | 				if (p->neis[j] == 0) continue;
    62 | 				if (p->neis[j] & DT_EXT_LINK)
    63 | 				{
    64 | 					bool con = false;
    65 | 					for (unsigned int k = p->firstLink; k != DT_NULL_LINK; k = tile->links[k].next)
    66 | 					{
    67 | 						if (tile->links[k].edge == j)
    68 | 						{
    69 | 							con = true;
    70 | 							break;
    71 | 						}
    72 | 					}
    73 | 					if (con)
    74 | 						c = duRGBA(255,255,255,48);
    75 | 					else
    76 | 						c = duRGBA(0,0,0,48);
    77 | 				}
    78 | 				else
    79 | 					c = duRGBA(0,48,64,32);
    80 | 			}
    81 | 			else
    82 | 			{
    83 | 				if (p->neis[j] != 0) continue;
    84 | 			}
    85 | 			
    86 | 			const float* v0 = &tile->verts[p->verts[j]*3];
    87 | 			const float* v1 = &tile->verts[p->verts[(j+1) % nj]*3];
    88 | 			
    89 | 			// Draw detail mesh edges which align with the actual poly edge.
    90 | 			// This is really slow.
    91 | 			for (int k = 0; k < pd->triCount; ++k)
    92 | 			{
    93 | 				const unsigned char* t = &tile->detailTris[(pd->triBase+k)*4];
    94 | 				const float* tv[3];
    95 | 				for (int m = 0; m < 3; ++m)
    96 | 				{
    97 | 					if (t[m] < p->vertCount)
>   98 | 						tv[m] = &tile->verts[p->verts[t[m]]*3];
    99 | 					else
   100 | 						tv[m] = &tile->detailVerts[(pd->vertBase+(t[m]-p->vertCount))*3];
   101 | 				}
   102 | 				for (int m = 0, n = 2; m < 3; n=m++)
   103 | 				{
   104 | 					if ((dtGetDetailTriEdgeFlags(t[3], n) & DT_DETAIL_EDGE_BOUNDARY) == 0)
   105 | 						continue;
   106 | 
   107 | 					if (distancePtLine2d(tv[n],v0,v1) < thr &&
   108 | 						distancePtLine2d(tv[m],v0,v1) < thr)
   109 | 					{
   110 | 						dd->vertex(tv[n], c);
   111 | 						dd->vertex(tv[m], c);
   112 | 					}
   113 | 				}
   114 | 			}
   115 | 		}
   116 | 	}
   117 | 	dd->end();
   118 | }
```

### Referenced Macro / Sibling Context
- Declaration `begin` (`DebugUtils/Source/DebugDraw.cpp:574`):
```cpp
void duDisplayList::begin(duDebugDrawPrimitives prim, float size)
{
	clear();
	m_prim = prim;
	m_primSize = size;
}

void duDisplayList::vertex(const float x, const float y, const float z, unsigned int color)
```
- Declaration `duRGBA` (`DebugUtils/Include/DebugDraw.h:76`):
```cpp
inline unsigned int duRGBA(int r, int g, int b, int a)
{
	return ((unsigned int)r) | ((unsigned int)g << 8) | ((unsigned int)b << 16) | ((unsigned int)a << 24);
}

inline unsigned int duRGBAf(float fr, float fg, float fb, float fa)
{
	unsigned char r = (unsigned char)(fr*255.0f);
```
- Declaration `dtGetDetailTriEdgeFlags` (`Detour/Include/DetourNavMesh.h:315`):
```cpp
inline int dtGetDetailTriEdgeFlags(unsigned char triFlags, int edgeIndex)
{
	return (triFlags >> (edgeIndex * 2)) & 0x3;
}

/// Configuration parameters used to define multi-tile navigation meshes.
/// The values are used to allocate space during the initialization of a navigation mesh.
/// @see dtNavMesh::init()
```
- Declaration `distancePtLine2d` (`DebugUtils/Source/DetourDebugDraw.cpp:26`):
```cpp
static float distancePtLine2d(const float* pt, const float* p, const float* q)
{
	float pqx = q[0] - p[0];
	float pqz = q[2] - p[2];
	float dx = pt[0] - p[0];
	float dz = pt[2] - p[2];
	float d = pqx*pqx + pqz*pqz;
	float t = pqx*dx + pqz*dz;
```

---
## HLD-032 — `DebugUtils/Source/DebugDraw.cpp:551` (`CPP`)
- **Enclosing Function**: `duDisplayList::resize` | **Card SHA-256**: `f0b0fb72745501eb4368846d49c5028e216d0a56efe6d7db50b443e139b18b69`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DebugUtils/Include -I<repo>/Recast/Include -I<repo>/Detour/Include -I<repo>/DetourTileCache/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DebugUtils.dir/Source/DebugDraw.cpp.o -c <repo>/DebugUtils/Source/DebugDraw.cpp`
- **Top File Includes**: `#include <string.h>`, `#include "DebugDraw.h"`, `#include "DetourMath.h"`, `#include "DetourNavMesh.h"`

### Source Context (lines 547-562; `>` marks flagged lines 551-551)
```cpp
   547 | void duDisplayList::resize(int cap)
   548 | {
   549 | 	float* newPos = new float[cap*3];
   550 | 	if (m_size)
>  551 | 		memcpy(newPos, m_pos, sizeof(float)*3*m_size);
   552 | 	delete [] m_pos;
   553 | 	m_pos = newPos;
   554 | 
   555 | 	unsigned int* newColor = new unsigned int[cap];
   556 | 	if (m_size)
   557 | 		memcpy(newColor, m_color, sizeof(unsigned int)*m_size);
   558 | 	delete [] m_color;
   559 | 	m_color = newColor;
   560 | 	
   561 | 	m_cap = cap;
   562 | }
```

---
## HLD-033 — `DetourCrowd/Source/DetourLocalBoundary.cpp:73` (`CPP`)
- **Enclosing Function**: `dtLocalBoundary::addSegment` | **Card SHA-256**: `3bbd4cf23b59793b094f300245261e806b22820f7ebe110b7533912db0608e49`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-125-memmove-unbounded` | `CWE-125` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-125 / CWE-787: memmove() length not bounded by buffer size --- potential OOB read or write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DetourCrowd/Include -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DetourCrowd.dir/Source/DetourLocalBoundary.cpp.o -c <repo>/DetourCrowd/Source/DetourLocalBoundary.cpp`
- **Top File Includes**: `#include <float.h>`, `#include <string.h>`, `#include "DetourLocalBoundary.h"`, `#include "DetourNavMeshQuery.h"`, `#include "DetourCommon.h"`, `#include "DetourAssert.h"`

### Source Context (lines 45-82; `>` marks flagged lines 73-73)
```cpp
    45 | void dtLocalBoundary::addSegment(const float dist, const float* s)
    46 | {
    47 | 	// Insert neighbour based on the distance.
    48 | 	Segment* seg = 0;
    49 | 	if (!m_nsegs)
    50 | 	{
    51 | 		// First, trivial accept.
    52 | 		seg = &m_segs[0];
    53 | 	}
    54 | 	else if (dist >= m_segs[m_nsegs-1].d)
    55 | 	{
    56 | 		// Further than the last segment, skip.
    57 | 		if (m_nsegs >= MAX_LOCAL_SEGS)
    58 | 			return;
    59 | 		// Last, trivial accept.
    60 | 		seg = &m_segs[m_nsegs];
    61 | 	}
    62 | 	else
    63 | 	{
    64 | 		// Insert inbetween.
    65 | 		int i;
    66 | 		for (i = 0; i < m_nsegs; ++i)
    67 | 			if (dist <= m_segs[i].d)
    68 | 				break;
    69 | 		const int tgt = i+1;
    70 | 		const int n = dtMin(m_nsegs-i, MAX_LOCAL_SEGS-tgt);
    71 | 		dtAssert(tgt+n <= MAX_LOCAL_SEGS);
    72 | 		if (n > 0)
>   73 | 			memmove(&m_segs[tgt], &m_segs[i], sizeof(Segment)*n);
    74 | 		seg = &m_segs[i];
    75 | 	}
    76 | 	
    77 | 	seg->d = dist;
    78 | 	memcpy(seg->s, s, sizeof(float)*6);
    79 | 	
    80 | 	if (m_nsegs < MAX_LOCAL_SEGS)
    81 | 		m_nsegs++;
    82 | }
```

### Referenced Macro / Sibling Context
- Declaration `addSegment` (`DetourCrowd/Source/DetourObstacleAvoidance.cpp:266`):
```cpp
void dtObstacleAvoidanceQuery::addSegment(const float* p, const float* q)
{
	if (m_nsegments >= m_maxSegments)
		return;
	
	dtObstacleSegment* seg = &m_segments[m_nsegments++];
	dtVcopy(seg->p, p);
	dtVcopy(seg->q, q);
```
- Declaration `dtMin` (`Detour/Include/DetourCommon.h:51`):
```cpp
template<class T> inline T dtMin(T a, T b) { return a < b ? a : b; }

/// Returns the maximum of two values.
///  @param[in]		a	Value A
///  @param[in]		b	Value B
///  @return The maximum of the two values.
template<class T> inline T dtMax(T a, T b) { return a > b ? a : b; }

```

---
## HLD-034 — `Detour/Source/DetourNode.cpp:100` (`CPP`)
- **Enclosing Function**: `dtNodePool::findNodes` | **Card SHA-256**: `85532ca664cdfdb294ef1e231ec98ee9c00d0b53b1e7d80d2e1d923684b859f7`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Detour.dir/Source/DetourNode.cpp.o -c <repo>/Detour/Source/DetourNode.cpp`
- **Top File Includes**: `#include "DetourNode.h"`, `#include "DetourAlloc.h"`, `#include "DetourAssert.h"`, `#include "DetourCommon.h"`, `#include <string.h>`

### Source Context (lines 89-106; `>` marks flagged lines 100-100)
```cpp
    89 | unsigned int dtNodePool::findNodes(dtPolyRef id, dtNode** nodes, const int maxNodes)
    90 | {
    91 | 	int n = 0;
    92 | 	unsigned int bucket = dtHashRef(id) & (m_hashSize-1);
    93 | 	dtNodeIndex i = m_first[bucket];
    94 | 	while (i != DT_NULL_IDX)
    95 | 	{
    96 | 		if (m_nodes[i].id == id)
    97 | 		{
    98 | 			if (n >= maxNodes)
    99 | 				return n;
>  100 | 			nodes[n++] = &m_nodes[i];
   101 | 		}
   102 | 		i = m_next[i];
   103 | 	}
   104 | 
   105 | 	return n;
   106 | }
```

### Referenced Macro / Sibling Context
- Declaration `dtHashRef` (`Detour/Source/DetourNode.cpp:27`):
```cpp
inline unsigned int dtHashRef(dtPolyRef a)
{
	a = (~a) + (a << 18); // a = (a << 18) - a - 1;
	a = a ^ (a >> 31);
	a = a * 21; // a = (a + (a << 2)) + (a << 4);
	a = a ^ (a >> 11);
	a = a + (a << 6);
	a = a ^ (a >> 22);
```

---
## HLD-035 — `Recast/Source/Recast.cpp:432` (`CPP`)
- **Enclosing Function**: `rcBuildCompactHeightfield` | **Card SHA-256**: `b59bd2b934b2ff5d880c2b7e3ba7c4274dcb85ea19d8b020b8ba757bde87975c`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Recast/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Recast.dir/Source/Recast.cpp.o -c <repo>/Recast/Source/Recast.cpp`
- **Top File Includes**: `#include "Recast.h"`, `#include "RecastAlloc.h"`, `#include "RecastAssert.h"`, `#include <math.h>`, `#include <string.h>`, `#include <stdio.h>`

### Source Context (lines 403-542; `>` marks flagged lines 432-432)
```cpp
   403 | bool rcBuildCompactHeightfield(rcContext* context, const int walkableHeight, const int walkableClimb,
   404 |                                const rcHeightfield& heightfield, rcCompactHeightfield& compactHeightfield)
   405 | {
   406 | 	rcAssert(context);
   407 | 
   408 | 	rcScopedTimer timer(context, RC_TIMER_BUILD_COMPACTHEIGHTFIELD);
   409 | 
   410 | 	const int xSize = heightfield.width;
   411 | 	const int zSize = heightfield.height;
   412 | 	const int spanCount = rcGetHeightFieldSpanCount(context, heightfield);
   413 | 
   414 | 	// Fill in header.
   415 | 	compactHeightfield.width = xSize;
   416 | 	compactHeightfield.height = zSize;
   417 | 	compactHeightfield.spanCount = spanCount;
   418 | 	compactHeightfield.walkableHeight = walkableHeight;
   419 | 	compactHeightfield.walkableClimb = walkableClimb;
   420 | 	compactHeightfield.maxRegions = 0;
   421 | 	rcVcopy(compactHeightfield.bmin, heightfield.bmin);
   422 | 	rcVcopy(compactHeightfield.bmax, heightfield.bmax);
   423 | 	compactHeightfield.bmax[1] += walkableHeight * heightfield.ch;
   424 | 	compactHeightfield.cs = heightfield.cs;
   425 | 	compactHeightfield.ch = heightfield.ch;
   426 | 	compactHeightfield.cells = (rcCompactCell*)rcAlloc(sizeof(rcCompactCell) * xSize * zSize, RC_ALLOC_PERM);
   427 | 	if (!compactHeightfield.cells)
   428 | 	{
   429 | 		context->log(RC_LOG_ERROR, "rcBuildCompactHeightfield: Out of memory 'chf.cells' (%d)", xSize * zSize);
   430 | 		return false;
   431 | 	}
>  432 | 	memset(compactHeightfield.cells, 0, sizeof(rcCompactCell) * xSize * zSize);
   433 | 	compactHeightfield.spans = (rcCompactSpan*)rcAlloc(sizeof(rcCompactSpan) * spanCount, RC_ALLOC_PERM);
   434 | 	if (!compactHeightfield.spans)
   435 | 	{
   436 | 		context->log(RC_LOG_ERROR, "rcBuildCompactHeightfield: Out of memory 'chf.spans' (%d)", spanCount);
   437 | 		return false;
   438 | 	}
   439 | 	memset(compactHeightfield.spans, 0, sizeof(rcCompactSpan) * spanCount);
   440 | 	compactHeightfield.areas = (unsigned char*)rcAlloc(sizeof(unsigned char) * spanCount, RC_ALLOC_PERM);
   441 | 	if (!compactHeightfield.areas)
   442 | 	{
   443 | 		context->log(RC_LOG_ERROR, "rcBuildCompactHeightfield: Out of memory 'chf.areas' (%d)", spanCount);
   444 | 		return false;
   445 | 	}
   446 | 	memset(compactHeightfield.areas, RC_NULL_AREA, sizeof(unsigned char) * spanCount);
   447 | 
   448 | 	const int MAX_HEIGHT = 0xffff;
   449 | 
   450 | 	// Fill in cells and spans.
   451 | 	int currentCellIndex = 0;
   452 | 	const int numColumns = xSize * zSize;
   453 | 	for (int columnIndex = 0; columnIndex < numColumns; ++columnIndex)
   454 | 	{
   455 | 		const rcSpan* span = heightfield.spans[columnIndex];
   456 | 			
   457 | 		// If there are no spans at this cell, just leave the data to index=0, count=0.
   458 | 		if (span == NULL)
   459 | 		{
   460 | 			continue;
   461 | 		}
   462 | 			
   463 | 		rcCompactCell& cell = compactHeightfield.cells[columnIndex];
   464 | 		cell.index = currentCellIndex;
   465 | 		cell.count = 0;
   466 | 
   467 | 		for (; span != NULL; span = span->next)
   468 | 		{
   469 | 			if (span->area != RC_NULL_AREA)
   470 | 			{
   471 | 				const int bot = (int)span->smax;
   472 | 				const int top = span->next ? (int)span->next->smin : MAX_HEIGHT;
   473 | 				compactHeightfield.spans[currentCellIndex].y = (unsigned short)rcClamp(bot, 0, 0xffff);
   474 | 				compactHeightfield.spans[currentCellIndex].h = (unsigned char)rcClamp(top - bot, 0, 0xff);
   475 | 				compactHeightfield.areas[currentCellIndex] = span->area;
   476 | 				currentCellIndex++;
   477 | 				cell.count++;
   478 | 			}
   479 | 		}
   480 | 	}
   481 | 	
   482 | 	// Find neighbour connections.
   483 | 	const int MAX_LAYERS = RC_NOT_CONNECTED - 1;
   484 | 	int maxLayerIndex = 0;
   485 | 	const int zStride = xSize; // for readability
   486 | 	for (int z = 0; z < zSize; ++z)
   487 | 	{
   488 | 		for (int x = 0; x < xSize; ++x)
   489 | 		{
   490 | 			const rcCompactCell& cell = compactHeightfield.cells[x + z * zStride];
   491 | 			for (int i = (int)cell.index, ni = (int)(cell.index + cell.count); i < ni; ++i)
   492 | 			{
   493 | 				rcCompactSpan& span = compactHeightfield.spans[i];
   494 | 
   495 | 				for (int dir = 0; dir < 4; ++dir)
   496 | 				{
   497 | 					rcSetCon(span, dir, RC_NOT_CONNECTED);
   498 | 					const int neighborX = x + rcGetDirOffsetX(dir);
   499 | 					const int neighborZ = z + rcGetDirOffsetY(dir);
   500 | 					// First check that the neighbour cell is in bounds.
   501 | 					if (neighborX < 0 || neighborZ < 0 || neighborX >= xSize || neighborZ >= zSize)
   502 | 					{
   503 | 						continue;
   504 | 					}
   505 | 
   506 | 					// Iterate over all neighbour spans and check if any of the is
   507 | 					// accessible from current cell.
   508 | 					const rcCompactCell& neighborCell = compactHeightfield.cells[neighborX + neighborZ * zStride];
   509 | 					for (int k = (int)neighborCell.index, nk = (int)(neighborCell.index + neighborCell.count); k < nk; ++k)
   510 | 					{
   511 | 						const rcCompactSpan& neighborSpan = compactHeightfield.spans[k];
   512 | 						const int bot = rcMax(span.y, neighborSpan.y);
   513 | 						const int top = rcMin(span.y + span.h, neighborSpan.y + neighborSpan.h);
   514 | 
   515 | 						// Check that the gap between the spans is walkable,
   516 | 						// and that the climb height between the gaps is not too high.
   517 | 						if ((top - bot) >= walkableHeight && rcAbs((int)neighborSpan.y - (int)span.y) <= walkableClimb)
   518 | 						{
   519 | 							// Mark direction as walkable.
   520 | 							const int layerIndex = k - (int)neighborCell.index;
   521 | 							if (layerIndex < 0 || layerIndex > MAX_LAYERS)
   522 | 							{
   523 | 								maxLayerIndex = rcMax(maxLayerIndex, layerIndex);
   524 | 								continue;
   525 | 							}
   526 | 							rcSetCon(span, dir, layerIndex);
   527 | 							break;
   528 | 						}
   529 | 					}
   530 | 				}
   531 | 			}
   532 | 		}
   533 | 	}
   534 | 
   535 | 	if (maxLayerIndex > MAX_LAYERS)
   536 | 	{
   537 | 		context->log(RC_LOG_ERROR, "rcBuildCompactHeightfield: Heightfield has too many layers %d (max: %d)",
   538 | 		         maxLayerIndex, MAX_LAYERS);
   539 | 	}
   540 | 
   541 | 	return true;
   542 | }
```

### Referenced Macro / Sibling Context
- Declaration `rcGetHeightFieldSpanCount` (`Recast/Source/Recast.cpp:384`):
```cpp
int rcGetHeightFieldSpanCount(rcContext* context, const rcHeightfield& heightfield)
{
	rcIgnoreUnused(context);

	const int numCols = heightfield.width * heightfield.height;
	int spanCount = 0;
	for (int columnIndex = 0; columnIndex < numCols; ++columnIndex)
	{
```
- Declaration `rcVcopy` (`Recast/Include/Recast.h:772`):
```cpp
inline void rcVcopy(float* dest, const float* v)
{
	dest[0] = v[0];
	dest[1] = v[1];
	dest[2] = v[2];
}

/// Returns the distance between two points.
```
- Declaration `rcAlloc` (`Recast/Include/RecastAlloc.h:58`):
```cpp
void* rcAlloc(size_t size, rcAllocHint hint);

/// Deallocates a memory block.  If @p ptr is NULL, this does nothing.
/// @warning This function leaves the value of @p ptr unchanged.  So it still
/// points to the same (now invalid) location, and not to null.
/// @param[in]    ptr  A pointer to a memory block previously allocated using #rcAlloc.
/// @see rcAlloc, rcAllocSetCustom
void rcFree(void* ptr);
```
- Declaration `log` (`Recast/Source/Recast.cpp:58`):
```cpp
void rcContext::log(const rcLogCategory category, const char* format, ...)
{
	if (!m_logEnabled)
	{
		return;
	}
	static const int MSG_SIZE = 512;
	char msg[MSG_SIZE];
```

---
## HLD-036 — `DebugUtils/Source/RecastDump.cpp:218` (`CPP`)
- **Enclosing Function**: `duReadContourSet` | **Card SHA-256**: `aa858ec01eacfcd1571ab097c364b38af81aef11d19ebf053f434722dcd3e89e`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DebugUtils/Include -I<repo>/Recast/Include -I<repo>/Detour/Include -I<repo>/DetourTileCache/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DebugUtils.dir/Source/RecastDump.cpp.o -c <repo>/DebugUtils/Source/RecastDump.cpp`
- **Top File Includes**: `#include <math.h>`, `#include <stdio.h>`, `#include <stdarg.h>`, `#include <string.h>`, `#include "Recast.h"`, `#include "RecastAlloc.h"`

### Source Context (lines 180-256; `>` marks flagged lines 218-218)
```cpp
   180 | bool duReadContourSet(struct rcContourSet& cset, duFileIO* io)
   181 | {
   182 | 	if (!io)
   183 | 	{
   184 | 		printf("duReadContourSet: input IO is null.\n"); 
   185 | 		return false;
   186 | 	}
   187 | 	if (!io->isReading())
   188 | 	{
   189 | 		printf("duReadContourSet: input IO not reading.\n"); 
   190 | 		return false;
   191 | 	}
   192 | 	
   193 | 	int magic = 0;
   194 | 	int version = 0;
   195 | 	
   196 | 	io->read(&magic, sizeof(magic));
   197 | 	io->read(&version, sizeof(version));
   198 | 	
   199 | 	if (magic != CSET_MAGIC)
   200 | 	{
   201 | 		printf("duReadContourSet: Bad voodoo.\n");
   202 | 		return false;
   203 | 	}
   204 | 	if (version != CSET_VERSION)
   205 | 	{
   206 | 		printf("duReadContourSet: Bad version.\n");
   207 | 		return false;
   208 | 	}
   209 | 	
   210 | 	io->read(&cset.nconts, sizeof(cset.nconts));
   211 | 
   212 | 	cset.conts = (rcContour*)rcAlloc(sizeof(rcContour)*cset.nconts, RC_ALLOC_PERM);
   213 | 	if (!cset.conts)
   214 | 	{
   215 | 		printf("duReadContourSet: Could not alloc contours (%d)\n", cset.nconts);
   216 | 		return false;
   217 | 	}
>  218 | 	memset(cset.conts, 0, sizeof(rcContour)*cset.nconts);
   219 | 	
   220 | 	io->read(cset.bmin, sizeof(cset.bmin));
   221 | 	io->read(cset.bmax, sizeof(cset.bmax));
   222 | 	
   223 | 	io->read(&cset.cs, sizeof(cset.cs));
   224 | 	io->read(&cset.ch, sizeof(cset.ch));
   225 | 	
   226 | 	io->read(&cset.width, sizeof(cset.width));
   227 | 	io->read(&cset.height, sizeof(cset.height));
   228 | 	io->read(&cset.borderSize, sizeof(cset.borderSize));
   229 | 	
   230 | 	for (int i = 0; i < cset.nconts; ++i)
   231 | 	{
   232 | 		rcContour& cont = cset.conts[i];
   233 | 		io->read(&cont.nverts, sizeof(cont.nverts));
   234 | 		io->read(&cont.nrverts, sizeof(cont.nrverts));
   235 | 		io->read(&cont.reg, sizeof(cont.reg));
   236 | 		io->read(&cont.area, sizeof(cont.area));
   237 | 
   238 | 		cont.verts = (int*)rcAlloc(sizeof(int)*4*cont.nverts, RC_ALLOC_PERM);
   239 | 		if (!cont.verts)
   240 | 		{
   241 | 			printf("duReadContourSet: Could not alloc contour verts (%d)\n", cont.nverts);
   242 | 			return false;
   243 | 		}
   244 | 		cont.rverts = (int*)rcAlloc(sizeof(int)*4*cont.nrverts, RC_ALLOC_PERM);
   245 | 		if (!cont.rverts)
   246 | 		{
   247 | 			printf("duReadContourSet: Could not alloc contour rverts (%d)\n", cont.nrverts);
   248 | 			return false;
   249 | 		}
   250 | 		
   251 | 		io->read(cont.verts, sizeof(int)*4*cont.nverts);
   252 | 		io->read(cont.rverts, sizeof(int)*4*cont.nrverts);
   253 | 	}
   254 | 	
   255 | 	return true;
   256 | }
```

### Referenced Macro / Sibling Context
- Declaration `rcAlloc` (`Recast/Include/RecastAlloc.h:58`):
```cpp
void* rcAlloc(size_t size, rcAllocHint hint);

/// Deallocates a memory block.  If @p ptr is NULL, this does nothing.
/// @warning This function leaves the value of @p ptr unchanged.  So it still
/// points to the same (now invalid) location, and not to null.
/// @param[in]    ptr  A pointer to a memory block previously allocated using #rcAlloc.
/// @see rcAlloc, rcAllocSetCustom
void rcFree(void* ptr);
```

---
## HLD-037 — `DetourTileCache/Source/DetourTileCacheBuilder.cpp:1372` (`CPP`)
- **Enclosing Function**: `mergePolys` | **Card SHA-256**: `c4c82776f076d4bbd7aa36ce495f9c67286267c6a8919f91e075af8aa119f78e`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DetourTileCache/Include -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DetourTileCache.dir/Source/DetourTileCacheBuilder.cpp.o -c <repo>/DetourTileCache/Source/DetourTileCacheBuilder.cpp`
- **Top File Includes**: `#include "DetourCommon.h"`, `#include "DetourMath.h"`, `#include "DetourStatus.h"`, `#include "DetourAssert.h"`, `#include "DetourTileCacheBuilder.h"`, `#include <string.h>`

### Source Context (lines 1364-1382; `>` marks flagged lines 1372-1372)
```cpp
  1364 | static void mergePolys(unsigned short* pa, unsigned short* pb, int ea, int eb)
  1365 | {
  1366 | 	unsigned short tmp[MAX_VERTS_PER_POLY*2];
  1367 | 	
  1368 | 	const int na = countPolyVerts(pa);
  1369 | 	const int nb = countPolyVerts(pb);
  1370 | 	
  1371 | 	// Merge polygons.
> 1372 | 	memset(tmp, 0xff, sizeof(unsigned short)*MAX_VERTS_PER_POLY*2);
  1373 | 	int n = 0;
  1374 | 	// Add pa
  1375 | 	for (int i = 0; i < na-1; ++i)
  1376 | 		tmp[n++] = pa[(ea+1+i) % na];
  1377 | 	// Add pb
  1378 | 	for (int i = 0; i < nb-1; ++i)
  1379 | 		tmp[n++] = pb[(eb+1+i) % nb];
  1380 | 	
  1381 | 	memcpy(pa, tmp, sizeof(unsigned short)*MAX_VERTS_PER_POLY);
  1382 | }
```

### Referenced Macro / Sibling Context
- Declaration `countPolyVerts` (`DetourTileCache/Source/DetourTileCacheBuilder.cpp:1287`):
```cpp
static int countPolyVerts(const unsigned short* p)
{
	for (int i = 0; i < MAX_VERTS_PER_POLY; ++i)
		if (p[i] == DT_TILECACHE_NULL_IDX)
			return i;
	return MAX_VERTS_PER_POLY;
}

```

---
## HLD-038 — `Recast/Source/RecastArea.cpp:306` (`CPP`)
- **Enclosing Function**: `rcMedianFilterWalkableArea` | **Card SHA-256**: `8ccbaa7057d44dd59c0cebacbc8899fb3e862858d6d3de9787410dc3cc5bc2d0`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Recast/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Recast.dir/Source/RecastArea.cpp.o -c <repo>/Recast/Source/RecastArea.cpp`
- **Top File Includes**: `#include "Recast.h"`, `#include "RecastAlloc.h"`, `#include "RecastAssert.h"`, `#include <string.h> // for memcpy and memset`

### Source Context (lines 289-369; `>` marks flagged lines 306-306)
```cpp
   289 | bool rcMedianFilterWalkableArea(rcContext* context, rcCompactHeightfield& compactHeightfield)
   290 | {
   291 | 	rcAssert(context);
   292 | 	
   293 | 	const int xSize = compactHeightfield.width;
   294 | 	const int zSize = compactHeightfield.height;
   295 | 	const int zStride = xSize; // For readability
   296 | 
   297 | 	rcScopedTimer timer(context, RC_TIMER_MEDIAN_AREA);
   298 | 
   299 | 	unsigned char* areas = (unsigned char*)rcAlloc(sizeof(unsigned char) * compactHeightfield.spanCount, RC_ALLOC_TEMP);
   300 | 	if (!areas)
   301 | 	{
   302 | 		context->log(RC_LOG_ERROR, "medianFilterWalkableArea: Out of memory 'areas' (%d).",
   303 | 		             compactHeightfield.spanCount);
   304 | 		return false;
   305 | 	}
>  306 | 	memset(areas, 0xff, sizeof(unsigned char) * compactHeightfield.spanCount);
   307 | 
   308 | 	for (int z = 0; z < zSize; ++z)
   309 | 	{
   310 | 		for (int x = 0; x < xSize; ++x)
   311 | 		{
   312 | 			const rcCompactCell& cell = compactHeightfield.cells[x + z * zStride];
   313 | 			const int maxSpanIndex = (int)(cell.index + cell.count);
   314 | 			for (int spanIndex = (int)cell.index; spanIndex < maxSpanIndex; ++spanIndex)
   315 | 			{
   316 | 				const rcCompactSpan& span = compactHeightfield.spans[spanIndex];
   317 | 				if (compactHeightfield.areas[spanIndex] == RC_NULL_AREA)
   318 | 				{
   319 | 					areas[spanIndex] = compactHeightfield.areas[spanIndex];
   320 | 					continue;
   321 | 				}
   322 | 
   323 | 				unsigned char neighborAreas[9];
   324 | 				for (int neighborIndex = 0; neighborIndex < 9; ++neighborIndex)
   325 | 				{
   326 | 					neighborAreas[neighborIndex] = compactHeightfield.areas[spanIndex];
   327 | 				}
   328 | 
   329 | 				for (int dir = 0; dir < 4; ++dir)
   330 | 				{
   331 | 					if (rcGetCon(span, dir) == RC_NOT_CONNECTED)
   332 | 					{
   333 | 						continue;
   334 | 					}
   335 | 					
   336 | 					const int aX = x + rcGetDirOffsetX(dir);
   337 | 					const int aZ = z + rcGetDirOffsetY(dir);
   338 | 					const int aIndex = (int)compactHeightfield.cells[aX + aZ * zStride].index + rcGetCon(span, dir);
   339 | 					if (compactHeightfield.areas[aIndex] != RC_NULL_AREA)
   340 | 					{
   341 | 						neighborAreas[dir * 2 + 0] = compactHeightfield.areas[aIndex];
   342 | 					}
   343 | 
   344 | 					const rcCompactSpan& aSpan = compactHeightfield.spans[aIndex];
   345 | 					const int dir2 = (dir + 1) & 0x3;
   346 | 					const int neighborConnection2 = rcGetCon(aSpan, dir2);
   347 | 					if (neighborConnection2 != RC_NOT_CONNECTED)
   348 | 					{
   349 | 						const int bX = aX + rcGetDirOffsetX(dir2);
   350 | 						const int bZ = aZ + rcGetDirOffsetY(dir2);
   351 | 						const int bIndex = (int)compactHeightfield.cells[bX + bZ * zStride].index + neighborConnection2;
   352 | 						if (compactHeightfield.areas[bIndex] != RC_NULL_AREA)
   353 | 						{
   354 | 							neighborAreas[dir * 2 + 1] = compactHeightfield.areas[bIndex];
   355 | 						}
   356 | 					}
   357 | 				}
   358 | 				insertSort(neighborAreas, 9);
   359 | 				areas[spanIndex] = neighborAreas[4];
   360 | 			}
   361 | 		}
   362 | 	}
   363 | 
   364 | 	memcpy(compactHeightfield.areas, areas, sizeof(unsigned char) * compactHeightfield.spanCount);
   365 | 
   366 | 	rcFree(areas);
   367 | 
   368 | 	return true;
   369 | }
```

### Referenced Macro / Sibling Context
- Declaration `rcAlloc` (`Recast/Include/RecastAlloc.h:58`):
```cpp
void* rcAlloc(size_t size, rcAllocHint hint);

/// Deallocates a memory block.  If @p ptr is NULL, this does nothing.
/// @warning This function leaves the value of @p ptr unchanged.  So it still
/// points to the same (now invalid) location, and not to null.
/// @param[in]    ptr  A pointer to a memory block previously allocated using #rcAlloc.
/// @see rcAlloc, rcAllocSetCustom
void rcFree(void* ptr);
```
- Declaration `log` (`Recast/Source/Recast.cpp:58`):
```cpp
void rcContext::log(const rcLogCategory category, const char* format, ...)
{
	if (!m_logEnabled)
	{
		return;
	}
	static const int MSG_SIZE = 512;
	char msg[MSG_SIZE];
```
- Declaration `rcGetCon` (`Recast/Include/Recast.h:1244`):
```cpp
inline int rcGetCon(const rcCompactSpan& span, int direction)
{
	const unsigned int shift = (unsigned int)direction * 6;
	return (span.con >> shift) & 0x3f;
}

/// Gets the standard width (x-axis) offset for the specified direction.
/// @param[in]		direction		The direction. [Limits: 0 <= value < 4]
```
- Declaration `rcGetDirOffsetX` (`Recast/Include/Recast.h:1253`):
```cpp
inline int rcGetDirOffsetX(int direction)
{
	static const int offset[4] = { -1, 0, 1, 0, };
	return offset[direction & 0x03];
}

// TODO (graham): Rename this to rcGetDirOffsetZ
/// Gets the standard height (z-axis) offset for the specified direction.
```

---
## HLD-039 — `Recast/Source/RecastMesh.cpp:1506` (`CPP`)
- **Enclosing Function**: `rcCopyPolyMesh` | **Card SHA-256**: `8e4e83fd224596759690ff26f939b462a38eaf0ebf63c597db5607fdc8edbd7a`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Recast/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Recast.dir/Source/RecastMesh.cpp.o -c <repo>/Recast/Source/RecastMesh.cpp`
- **Top File Includes**: `#include <math.h>`, `#include <string.h>`, `#include <stdio.h>`, `#include "Recast.h"`, `#include "RecastAlloc.h"`, `#include "RecastAssert.h"`

### Source Context (lines 1478-1541; `>` marks flagged lines 1506-1506)
```cpp
  1478 | bool rcCopyPolyMesh(rcContext* ctx, const rcPolyMesh& src, rcPolyMesh& dst)
  1479 | {
  1480 | 	rcAssert(ctx);
  1481 | 	
  1482 | 	// Destination must be empty.
  1483 | 	rcAssert(dst.verts == 0);
  1484 | 	rcAssert(dst.polys == 0);
  1485 | 	rcAssert(dst.regs == 0);
  1486 | 	rcAssert(dst.areas == 0);
  1487 | 	rcAssert(dst.flags == 0);
  1488 | 	
  1489 | 	dst.nverts = src.nverts;
  1490 | 	dst.npolys = src.npolys;
  1491 | 	dst.maxpolys = src.npolys;
  1492 | 	dst.nvp = src.nvp;
  1493 | 	rcVcopy(dst.bmin, src.bmin);
  1494 | 	rcVcopy(dst.bmax, src.bmax);
  1495 | 	dst.cs = src.cs;
  1496 | 	dst.ch = src.ch;
  1497 | 	dst.borderSize = src.borderSize;
  1498 | 	dst.maxEdgeError = src.maxEdgeError;
  1499 | 	
  1500 | 	dst.verts = (unsigned short*)rcAlloc(sizeof(unsigned short)*src.nverts*3, RC_ALLOC_PERM);
  1501 | 	if (!dst.verts)
  1502 | 	{
  1503 | 		ctx->log(RC_LOG_ERROR, "rcCopyPolyMesh: Out of memory 'dst.verts' (%d).", src.nverts*3);
  1504 | 		return false;
  1505 | 	}
> 1506 | 	memcpy(dst.verts, src.verts, sizeof(unsigned short)*src.nverts*3);
  1507 | 	
  1508 | 	dst.polys = (unsigned short*)rcAlloc(sizeof(unsigned short)*src.npolys*2*src.nvp, RC_ALLOC_PERM);
  1509 | 	if (!dst.polys)
  1510 | 	{
  1511 | 		ctx->log(RC_LOG_ERROR, "rcCopyPolyMesh: Out of memory 'dst.polys' (%d).", src.npolys*2*src.nvp);
  1512 | 		return false;
  1513 | 	}
  1514 | 	memcpy(dst.polys, src.polys, sizeof(unsigned short)*src.npolys*2*src.nvp);
  1515 | 	
  1516 | 	dst.regs = (unsigned short*)rcAlloc(sizeof(unsigned short)*src.npolys, RC_ALLOC_PERM);
  1517 | 	if (!dst.regs)
  1518 | 	{
  1519 | 		ctx->log(RC_LOG_ERROR, "rcCopyPolyMesh: Out of memory 'dst.regs' (%d).", src.npolys);
  1520 | 		return false;
  1521 | 	}
  1522 | 	memcpy(dst.regs, src.regs, sizeof(unsigned short)*src.npolys);
  1523 | 	
  1524 | 	dst.areas = (unsigned char*)rcAlloc(sizeof(unsigned char)*src.npolys, RC_ALLOC_PERM);
  1525 | 	if (!dst.areas)
  1526 | 	{
  1527 | 		ctx->log(RC_LOG_ERROR, "rcCopyPolyMesh: Out of memory 'dst.areas' (%d).", src.npolys);
  1528 | 		return false;
  1529 | 	}
  1530 | 	memcpy(dst.areas, src.areas, sizeof(unsigned char)*src.npolys);
  1531 | 	
  1532 | 	dst.flags = (unsigned short*)rcAlloc(sizeof(unsigned short)*src.npolys, RC_ALLOC_PERM);
  1533 | 	if (!dst.flags)
  1534 | 	{
  1535 | 		ctx->log(RC_LOG_ERROR, "rcCopyPolyMesh: Out of memory 'dst.flags' (%d).", src.npolys);
  1536 | 		return false;
  1537 | 	}
  1538 | 	memcpy(dst.flags, src.flags, sizeof(unsigned short)*src.npolys);
  1539 | 	
  1540 | 	return true;
  1541 | }
```

### Referenced Macro / Sibling Context
- Declaration `rcVcopy` (`Recast/Include/Recast.h:772`):
```cpp
inline void rcVcopy(float* dest, const float* v)
{
	dest[0] = v[0];
	dest[1] = v[1];
	dest[2] = v[2];
}

/// Returns the distance between two points.
```
- Declaration `rcAlloc` (`Recast/Include/RecastAlloc.h:58`):
```cpp
void* rcAlloc(size_t size, rcAllocHint hint);

/// Deallocates a memory block.  If @p ptr is NULL, this does nothing.
/// @warning This function leaves the value of @p ptr unchanged.  So it still
/// points to the same (now invalid) location, and not to null.
/// @param[in]    ptr  A pointer to a memory block previously allocated using #rcAlloc.
/// @see rcAlloc, rcAllocSetCustom
void rcFree(void* ptr);
```
- Declaration `log` (`Recast/Source/Recast.cpp:58`):
```cpp
void rcContext::log(const rcLogCategory category, const char* format, ...)
{
	if (!m_logEnabled)
	{
		return;
	}
	static const int MSG_SIZE = 512;
	char msg[MSG_SIZE];
```

---
## HLD-040 — `DetourCrowd/Source/DetourObstacleAvoidance.cpp:442` (`CPP`)
- **Enclosing Function**: `dtObstacleAvoidanceQuery::sampleVelocityGrid` | **Card SHA-256**: `a22aec30fcbe1d79fa7e6570120b208a4de4b801b404935b1208ce27b4bd741f`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DetourCrowd/Include -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DetourCrowd.dir/Source/DetourObstacleAvoidance.cpp.o -c <repo>/DetourCrowd/Source/DetourObstacleAvoidance.cpp`
- **Top File Includes**: `#include "DetourObstacleAvoidance.h"`, `#include "DetourCommon.h"`, `#include "DetourMath.h"`, `#include "DetourAlloc.h"`, `#include "DetourAssert.h"`, `#include <string.h>`

### Source Context (lines 435-482; `>` marks flagged lines 442-442)
```cpp
   435 | int dtObstacleAvoidanceQuery::sampleVelocityGrid(const float* pos, const float rad, const float vmax,
   436 | 												 const float* vel, const float* dvel, float* nvel,
   437 | 												 const dtObstacleAvoidanceParams* params,
   438 | 												 dtObstacleAvoidanceDebugData* debug)
   439 | {
   440 | 	prepare(pos, dvel);
   441 | 	
>  442 | 	memcpy(&m_params, params, sizeof(dtObstacleAvoidanceParams));
   443 | 	m_invHorizTime = 1.0f / m_params.horizTime;
   444 | 	m_vmax = vmax;
   445 | 	m_invVmax = vmax > 0 ? 1.0f / vmax : FLT_MAX;
   446 | 	
   447 | 	dtVset(nvel, 0,0,0);
   448 | 	
   449 | 	if (debug)
   450 | 		debug->reset();
   451 | 
   452 | 	const float cvx = dvel[0] * m_params.velBias;
   453 | 	const float cvz = dvel[2] * m_params.velBias;
   454 | 	const float cs = vmax * 2 * (1 - m_params.velBias) / (float)(m_params.gridSize-1);
   455 | 	const float half = (m_params.gridSize-1)*cs*0.5f;
   456 | 		
   457 | 	float minPenalty = FLT_MAX;
   458 | 	int ns = 0;
   459 | 		
   460 | 	for (int y = 0; y < m_params.gridSize; ++y)
   461 | 	{
   462 | 		for (int x = 0; x < m_params.gridSize; ++x)
   463 | 		{
   464 | 			float vcand[3];
   465 | 			vcand[0] = cvx + x*cs - half;
   466 | 			vcand[1] = 0;
   467 | 			vcand[2] = cvz + y*cs - half;
   468 | 			
   469 | 			if (dtSqr(vcand[0])+dtSqr(vcand[2]) > dtSqr(vmax+cs/2)) continue;
   470 | 			
   471 | 			const float penalty = processSample(vcand, cs, pos,rad,vel,dvel, minPenalty, debug);
   472 | 			ns++;
   473 | 			if (penalty < minPenalty)
   474 | 			{
   475 | 				minPenalty = penalty;
   476 | 				dtVcopy(nvel, vcand);
   477 | 			}
   478 | 		}
   479 | 	}
   480 | 	
   481 | 	return ns;
   482 | }
```

### Referenced Macro / Sibling Context
- Declaration `prepare` (`DetourCrowd/Source/DetourObstacleAvoidance.cpp:276`):
```cpp
void dtObstacleAvoidanceQuery::prepare(const float* pos, const float* dvel)
{
	// Prepare obstacles
	for (int i = 0; i < m_ncircles; ++i)
	{
		dtObstacleCircle* cir = &m_circles[i];
		
		// Side
```
- Declaration `dtVset` (`Detour/Include/DetourCommon.h:182`):
```cpp
inline void dtVset(float* dest, const float x, const float y, const float z)
{
	dest[0] = x; dest[1] = y; dest[2] = z;
}

/// Performs a vector copy.
///  @param[out]	dest	The result. [(x, y, z)]
///  @param[in]		a		The vector to copy. [(x, y, z)]
```
- Declaration `reset` (`DetourCrowd/Source/DetourObstacleAvoidance.cpp:141`):
```cpp
void dtObstacleAvoidanceDebugData::reset()
{
	m_nsamples = 0;
}

void dtObstacleAvoidanceDebugData::addSample(const float* vel, const float ssize, const float pen,
											 const float vpen, const float vcpen, const float spen, const float tpen)
{
```
- Declaration `dtSqr` (`Detour/Include/DetourCommon.h:67`):
```cpp
template<class T> inline T dtSqr(T a) { return a*a; }

/// Clamps the value to the specified range.
///  @param[in]		v	The value to clamp.
///  @param[in]		mn	The minimum permitted return value.
///  @param[in]		mx	The maximum permitted return value.
///  @return The value, clamped to the specified range.
template<class T> inline T dtClamp(T v, T mn, T mx) { return v < mn ? mn : (v > mx ? mx : v); }
```

---
## HLD-041 — `Recast/Source/RecastRasterization.cpp:243` (`CPP`)
- **Enclosing Function**: `dividePoly` | **Card SHA-256**: `8caf7b78bae2c0cd382a76b4018c0eee879b3131d40070a6bea5276a1eb3306b`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Recast/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Recast.dir/Source/RecastRasterization.cpp.o -c <repo>/Recast/Source/RecastRasterization.cpp`
- **Top File Includes**: `#include <math.h>`, `#include "Recast.h"`, `#include "RecastAlloc.h"`, `#include "RecastAssert.h"`

### Source Context (lines 232-295; `>` marks flagged lines 243-243)
```cpp
   232 | static void dividePoly(const float* inVerts, int inVertsCount,
   233 |                        float* outVerts1, int* outVerts1Count,
   234 |                        float* outVerts2, int* outVerts2Count,
   235 |                        float axisOffset, rcAxis axis)
   236 | {
   237 | 	rcAssert(inVertsCount <= 12);
   238 | 	
   239 | 	// How far positive or negative away from the separating axis is each vertex.
   240 | 	float inVertAxisDelta[12];
   241 | 	for (int inVert = 0; inVert < inVertsCount; ++inVert)
   242 | 	{
>  243 | 		inVertAxisDelta[inVert] = axisOffset - inVerts[inVert * 3 + axis];
   244 | 	}
   245 | 
   246 | 	int poly1Vert = 0;
   247 | 	int poly2Vert = 0;
   248 | 	for (int inVertA = 0, inVertB = inVertsCount - 1; inVertA < inVertsCount; inVertB = inVertA, ++inVertA)
   249 | 	{
   250 | 		// If the two vertices are on the same side of the separating axis
   251 | 		bool sameSide = (inVertAxisDelta[inVertA] >= 0) == (inVertAxisDelta[inVertB] >= 0);
   252 | 
   253 | 		if (!sameSide)
   254 | 		{
   255 | 			float s = inVertAxisDelta[inVertB] / (inVertAxisDelta[inVertB] - inVertAxisDelta[inVertA]);
   256 | 			outVerts1[poly1Vert * 3 + 0] = inVerts[inVertB * 3 + 0] + (inVerts[inVertA * 3 + 0] - inVerts[inVertB * 3 + 0]) * s;
   257 | 			outVerts1[poly1Vert * 3 + 1] = inVerts[inVertB * 3 + 1] + (inVerts[inVertA * 3 + 1] - inVerts[inVertB * 3 + 1]) * s;
   258 | 			outVerts1[poly1Vert * 3 + 2] = inVerts[inVertB * 3 + 2] + (inVerts[inVertA * 3 + 2] - inVerts[inVertB * 3 + 2]) * s;
   259 | 			rcVcopy(&outVerts2[poly2Vert * 3], &outVerts1[poly1Vert * 3]);
   260 | 			poly1Vert++;
   261 | 			poly2Vert++;
   262 | 			
   263 | 			// add the inVertA point to the right polygon. Do NOT add points that are on the dividing line
   264 | 			// since these were already added above
   265 | 			if (inVertAxisDelta[inVertA] > 0)
   266 | 			{
   267 | 				rcVcopy(&outVerts1[poly1Vert * 3], &inVerts[inVertA * 3]);
   268 | 				poly1Vert++;
   269 | 			}
   270 | 			else if (inVertAxisDelta[inVertA] < 0)
   271 | 			{
   272 | 				rcVcopy(&outVerts2[poly2Vert * 3], &inVerts[inVertA * 3]);
   273 | 				poly2Vert++;
   274 | 			}
   275 | 		}
   276 | 		else
   277 | 		{
   278 | 			// add the inVertA point to the right polygon. Addition is done even for points on the dividing line
   279 | 			if (inVertAxisDelta[inVertA] >= 0)
   280 | 			{
   281 | 				rcVcopy(&outVerts1[poly1Vert * 3], &inVerts[inVertA * 3]);
   282 | 				poly1Vert++;
   283 | 				if (inVertAxisDelta[inVertA] != 0)
   284 | 				{
   285 | 					continue;
   286 | 				}
   287 | 			}
   288 | 			rcVcopy(&outVerts2[poly2Vert * 3], &inVerts[inVertA * 3]);
   289 | 			poly2Vert++;
   290 | 		}
   291 | 	}
   292 | 
   293 | 	*outVerts1Count = poly1Vert;
   294 | 	*outVerts2Count = poly2Vert;
   295 | }
```

### Referenced Macro / Sibling Context
- Declaration `rcVcopy` (`Recast/Include/Recast.h:772`):
```cpp
inline void rcVcopy(float* dest, const float* v)
{
	dest[0] = v[0];
	dest[1] = v[1];
	dest[2] = v[2];
}

/// Returns the distance between two points.
```

---
## HLD-042 — `DetourCrowd/Source/DetourCrowd.cpp:175` (`CPP`)
- **Enclosing Function**: `addNeighbour` | **Card SHA-256**: `f7ecb29057e576886c4ec237a40a5603c97e550161f36ad514af626150b58fa5`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-125-memmove-unbounded` | `CWE-125` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-125 / CWE-787: memmove() length not bounded by buffer size --- potential OOB read or write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DetourCrowd/Include -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DetourCrowd.dir/Source/DetourCrowd.cpp.o -c <repo>/DetourCrowd/Source/DetourCrowd.cpp`
- **Top File Includes**: `#include <string.h>`, `#include <float.h>`, `#include <stdlib.h>`, `#include <new>`, `#include "DetourCrowd.h"`, `#include "DetourNavMesh.h"`

### Source Context (lines 147-185; `>` marks flagged lines 175-175)
```cpp
   147 | static int addNeighbour(const int idx, const float dist,
   148 | 						dtCrowdNeighbour* neis, const int nneis, const int maxNeis)
   149 | {
   150 | 	// Insert neighbour based on the distance.
   151 | 	dtCrowdNeighbour* nei = 0;
   152 | 	if (!nneis)
   153 | 	{
   154 | 		nei = &neis[nneis];
   155 | 	}
   156 | 	else if (dist >= neis[nneis-1].dist)
   157 | 	{
   158 | 		if (nneis >= maxNeis)
   159 | 			return nneis;
   160 | 		nei = &neis[nneis];
   161 | 	}
   162 | 	else
   163 | 	{
   164 | 		int i;
   165 | 		for (i = 0; i < nneis; ++i)
   166 | 			if (dist <= neis[i].dist)
   167 | 				break;
   168 | 		
   169 | 		const int tgt = i+1;
   170 | 		const int n = dtMin(nneis-i, maxNeis-tgt);
   171 | 		
   172 | 		dtAssert(tgt+n <= maxNeis);
   173 | 		
   174 | 		if (n > 0)
>  175 | 			memmove(&neis[tgt], &neis[i], sizeof(dtCrowdNeighbour)*n);
   176 | 		nei = &neis[i];
   177 | 	}
   178 | 	
   179 | 	memset(nei, 0, sizeof(dtCrowdNeighbour));
   180 | 	
   181 | 	nei->idx = idx;
   182 | 	nei->dist = dist;
   183 | 	
   184 | 	return dtMin(nneis+1, maxNeis);
   185 | }
```

### Referenced Macro / Sibling Context
- Declaration `dtMin` (`Detour/Include/DetourCommon.h:51`):
```cpp
template<class T> inline T dtMin(T a, T b) { return a < b ? a : b; }

/// Returns the maximum of two values.
///  @param[in]		a	Value A
///  @param[in]		b	Value B
///  @return The maximum of the two values.
template<class T> inline T dtMax(T a, T b) { return a > b ? a : b; }

```

---
## HLD-043 — `Detour/Source/DetourNavMesh.cpp:712` (`CPP`)
- **Enclosing Function**: `dtNavMesh::getPolyHeight` | **Card SHA-256**: `c8ccadfb7c496980cc9eb8e3cc6fa848046b009ce260993108c2392806632f82`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Detour.dir/Source/DetourNavMesh.cpp.o -c <repo>/Detour/Source/DetourNavMesh.cpp`
- **Top File Includes**: `#include <float.h>`, `#include <string.h>`, `#include <stdio.h>`, `#include "DetourNavMesh.h"`, `#include "DetourNode.h"`, `#include "DetourCommon.h"`

### Source Context (lines 683-732; `>` marks flagged lines 712-712)
```cpp
   683 | bool dtNavMesh::getPolyHeight(const dtMeshTile* tile, const dtPoly* poly, const float* pos, float* height) const
   684 | {
   685 | 	// Off-mesh connections do not have detail polys and getting height
   686 | 	// over them does not make sense.
   687 | 	if (poly->getType() == DT_POLYTYPE_OFFMESH_CONNECTION)
   688 | 		return false;
   689 | 
   690 | 	const unsigned int ip = (unsigned int)(poly - tile->polys);
   691 | 	const dtPolyDetail* pd = &tile->detailMeshes[ip];
   692 | 	
   693 | 	float verts[DT_VERTS_PER_POLYGON*3];	
   694 | 	const int nv = poly->vertCount;
   695 | 	for (int i = 0; i < nv; ++i)
   696 | 		dtVcopy(&verts[i*3], &tile->verts[poly->verts[i]*3]);
   697 | 	
   698 | 	if (!dtPointInPolygon(pos, verts, nv))
   699 | 		return false;
   700 | 
   701 | 	if (!height)
   702 | 		return true;
   703 | 	
   704 | 	// Find height at the location.
   705 | 	for (int j = 0; j < pd->triCount; ++j)
   706 | 	{
   707 | 		const unsigned char* t = &tile->detailTris[(pd->triBase+j)*4];
   708 | 		const float* v[3];
   709 | 		for (int k = 0; k < 3; ++k)
   710 | 		{
   711 | 			if (t[k] < poly->vertCount)
>  712 | 				v[k] = &tile->verts[poly->verts[t[k]]*3];
   713 | 			else
   714 | 				v[k] = &tile->detailVerts[(pd->vertBase+(t[k]-poly->vertCount))*3];
   715 | 		}
   716 | 		float h;
   717 | 		if (dtClosestHeightPointTriangle(pos, v[0], v[1], v[2], h))
   718 | 		{
   719 | 			*height = h;
   720 | 			return true;
   721 | 		}
   722 | 	}
   723 | 
   724 | 	// If all triangle checks failed above (can happen with degenerate triangles
   725 | 	// or larger floating point values) the point is on an edge, so just select
   726 | 	// closest. This should almost never happen so the extra iteration here is
   727 | 	// ok.
   728 | 	float closest[3];
   729 | 	closestPointOnDetailEdges(tile, poly, pos, closest, false);
   730 | 	*height = closest[1];
   731 | 	return true;
   732 | }
```

### Referenced Macro / Sibling Context
- Declaration `getPolyHeight` (`Detour/Source/DetourNavMeshQuery.cpp:591`):
```cpp
dtStatus dtNavMeshQuery::getPolyHeight(dtPolyRef ref, const float* pos, float* height) const
{
	dtAssert(m_nav);

	const dtMeshTile* tile = 0;
	const dtPoly* poly = 0;
	if (dtStatusFailed(m_nav->getTileAndPolyByRef(ref, &tile, &poly)))
		return DT_FAILURE | DT_INVALID_PARAM;
```
- Declaration `dtVcopy` (`Detour/Include/DetourCommon.h:190`):
```cpp
inline void dtVcopy(float* dest, const float* a)
{
	dest[0] = a[0];
	dest[1] = a[1];
	dest[2] = a[2];
}

/// Derives the scalar length of the vector.
```
- Declaration `dtPointInPolygon` (`Detour/Include/DetourCommon.h:412`):
```cpp
bool dtPointInPolygon(const float* pt, const float* verts, const int nverts);

bool dtDistancePtPolyEdgesSqr(const float* pt, const float* verts, const int nverts,
							float* ed, float* et);

float dtDistancePtSegSqr2D(const float* pt, const float* p, const float* q, float& t);

/// Derives the centroid of a convex polygon.
```
- Declaration `dtClosestHeightPointTriangle` (`Detour/Include/DetourCommon.h:396`):
```cpp
bool dtClosestHeightPointTriangle(const float* p, const float* a, const float* b, const float* c, float& h);

bool dtIntersectSegmentPoly2D(const float* p0, const float* p1,
							  const float* verts, int nverts,
							  float& tmin, float& tmax,
							  int& segMin, int& segMax);

bool dtIntersectSegSeg2D(const float* ap, const float* aq,
```

---
## HLD-044 — `Recast/Source/RecastMeshDetail.cpp:1359` (`CPP`)
- **Enclosing Function**: `rcBuildPolyMeshDetail` | **Card SHA-256**: `b08bd9631ca99fa05a65efc338332d5be3adbf01a268c40162a85c2d67921dc7`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Recast/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Recast.dir/Source/RecastMeshDetail.cpp.o -c <repo>/Recast/Source/RecastMeshDetail.cpp`
- **Top File Includes**: `#include <float.h>`, `#include <math.h>`, `#include <string.h>`, `#include <stdlib.h>`, `#include <stdio.h>`, `#include "Recast.h"`

### Source Context (lines 1183-1399; `>` marks flagged lines 1359-1359)
```cpp
  1183 | bool rcBuildPolyMeshDetail(rcContext* ctx, const rcPolyMesh& mesh, const rcCompactHeightfield& chf,
  1184 | 						   const float sampleDist, const float sampleMaxError,
  1185 | 						   rcPolyMeshDetail& dmesh)
  1186 | {
  1187 | 	rcAssert(ctx);
  1188 | 	
  1189 | 	rcScopedTimer timer(ctx, RC_TIMER_BUILD_POLYMESHDETAIL);
  1190 | 	
  1191 | 	if (mesh.nverts == 0 || mesh.npolys == 0)
  1192 | 		return true;
  1193 | 	
  1194 | 	const int nvp = mesh.nvp;
  1195 | 	const float cs = mesh.cs;
  1196 | 	const float ch = mesh.ch;
  1197 | 	const float* orig = mesh.bmin;
  1198 | 	const int borderSize = mesh.borderSize;
  1199 | 	const int heightSearchRadius = rcMax(1, (int)ceilf(mesh.maxEdgeError));
  1200 | 	
  1201 | 	rcTempVector<int> edges(64);
  1202 | 	rcTempVector<int> tris(512);
  1203 | 	rcTempVector<int> arr(512);
  1204 | 	rcTempVector<int> samples(512);
  1205 | 	float verts[256*3];
  1206 | 	rcHeightPatch hp;
  1207 | 	int nPolyVerts = 0;
  1208 | 	int maxhw = 0, maxhh = 0;
  1209 | 	
  1210 | 	rcScopedDelete<int> bounds((int*)rcAlloc(sizeof(int)*mesh.npolys*4, RC_ALLOC_TEMP));
  1211 | 	if (!bounds)
  1212 | 	{
  1213 | 		ctx->log(RC_LOG_ERROR, "rcBuildPolyMeshDetail: Out of memory 'bounds' (%d).", mesh.npolys*4);
  1214 | 		return false;
  1215 | 	}
  1216 | 	rcScopedDelete<float> poly((float*)rcAlloc(sizeof(float)*nvp*3, RC_ALLOC_TEMP));
  1217 | 	if (!poly)
  1218 | 	{
  1219 | 		ctx->log(RC_LOG_ERROR, "rcBuildPolyMeshDetail: Out of memory 'poly' (%d).", nvp*3);
  1220 | 		return false;
  1221 | 	}
  1222 | 	
  1223 | 	// Find max size for a polygon area.
  1224 | 	for (int i = 0; i < mesh.npolys; ++i)
  1225 | 	{
  1226 | 		const unsigned short* p = &mesh.polys[i*nvp*2];
  1227 | 		int& xmin = bounds[i*4+0];
  1228 | 		int& xmax = bounds[i*4+1];
  1229 | 		int& ymin = bounds[i*4+2];
  1230 | 		int& ymax = bounds[i*4+3];
  1231 | 		xmin = chf.width;
  1232 | 		xmax = 0;
  1233 | 		ymin = chf.height;
  1234 | 		ymax = 0;
  1235 | 		for (int j = 0; j < nvp; ++j)
  1236 | 		{
  1237 | 			if(p[j] == RC_MESH_NULL_IDX) break;
  1238 | 			const unsigned short* v = &mesh.verts[p[j]*3];
  1239 | 			xmin = rcMin(xmin, (int)v[0]);
  1240 | 			xmax = rcMax(xmax, (int)v[0]);
  1241 | 			ymin = rcMin(ymin, (int)v[2]);
  1242 | 			ymax = rcMax(ymax, (int)v[2]);
  1243 | 			nPolyVerts++;
  1244 | 		}
  1245 | 		xmin = rcMax(0,xmin-1);
  1246 | 		xmax = rcMin(chf.width,xmax+1);
  1247 | 		ymin = rcMax(0,ymin-1);
  1248 | 		ymax = rcMin(chf.height,ymax+1);
  1249 | 		if (xmin >= xmax || ymin >= ymax) continue;
  1250 | 		maxhw = rcMax(maxhw, xmax-xmin);
  1251 | 		maxhh = rcMax(maxhh, ymax-ymin);
  1252 | 	}
  1253 | 	
  1254 | 	hp.data = (unsigned short*)rcAlloc(sizeof(unsigned short)*maxhw*maxhh, RC_ALLOC_TEMP);
  1255 | 	if (!hp.data)
  1256 | 	{
  1257 | 		ctx->log(RC_LOG_ERROR, "rcBuildPolyMeshDetail: Out of memory 'hp.data' (%d).", maxhw*maxhh);
  1258 | 		return false;
  1259 | 	}
  1260 | 	
  1261 | 	dmesh.nmeshes = mesh.npolys;
  1262 | 	dmesh.nverts = 0;
  1263 | 	dmesh.ntris = 0;
  1264 | 	dmesh.meshes = (unsigned int*)rcAlloc(sizeof(unsigned int)*dmesh.nmeshes*4, RC_ALLOC_PERM);
  1265 | 	if (!dmesh.meshes)
  1266 | 	{
  1267 | 		ctx->log(RC_LOG_ERROR, "rcBuildPolyMeshDetail: Out of memory 'dmesh.meshes' (%d).", dmesh.nmeshes*4);
  1268 | 		return false;
  1269 | 	}
  1270 | 	
  1271 | 	int vcap = nPolyVerts+nPolyVerts/2;
  1272 | 	int tcap = vcap*2;
  1273 | 	
  1274 | 	dmesh.nverts = 0;
  1275 | 	dmesh.verts = (float*)rcAlloc(sizeof(float)*vcap*3, RC_ALLOC_PERM);
  1276 | 	if (!dmesh.verts)
  1277 | 	{
  1278 | 		ctx->log(RC_LOG_ERROR, "rcBuildPolyMeshDetail: Out of memory 'dmesh.verts' (%d).", vcap*3);
  1279 | 		return false;
  1280 | 	}
  1281 | 	dmesh.ntris = 0;
  1282 | 	dmesh.tris = (unsigned char*)rcAlloc(sizeof(unsigned char)*tcap*4, RC_ALLOC_PERM);
  1283 | 	if (!dmesh.tris)
  1284 | 	{
  1285 | 		ctx->log(RC_LOG_ERROR, "rcBuildPolyMeshDetail: Out of memory 'dmesh.tris' (%d).", tcap*4);
  1286 | 		return false;
  1287 | 	}
  1288 | 	
  1289 | 	for (int i = 0; i < mesh.npolys; ++i)
  1290 | 	{
  1291 | 		const unsigned short* p = &mesh.polys[i*nvp*2];
  1292 | 		
  1293 | 		// Store polygon vertices for processing.
  1294 | 		int npoly = 0;
  1295 | 		for (int j = 0; j < nvp; ++j)
  1296 | 		{
  1297 | 			if(p[j] == RC_MESH_NULL_IDX) break;
  1298 | 			const unsigned short* v = &mesh.verts[p[j]*3];
  1299 | 			poly[j*3+0] = v[0]*cs;
  1300 | 			poly[j*3+1] = v[1]*ch;
  1301 | 			poly[j*3+2] = v[2]*cs;
  1302 | 			npoly++;
  1303 | 		}
  1304 | 		
  1305 | 		// Get the height data from the area of the polygon.
  1306 | 		hp.xmin = bounds[i*4+0];
  1307 | 		hp.ymin = bounds[i*4+2];
  1308 | 		hp.width = bounds[i*4+1]-bounds[i*4+0];
  1309 | 		hp.height = bounds[i*4+3]-bounds[i*4+2];
  1310 | 		getHeightData(ctx, chf, p, npoly, mesh.verts, borderSize, hp, arr, mesh.regs[i]);
  1311 | 		
  1312 | 		// Build detail mesh.
  1313 | 		int nverts = 0;
  1314 | 		if (!buildPolyDetail(ctx, poly, npoly,
  1315 | 							 sampleDist, sampleMaxError,
  1316 | 							 heightSearchRadius, chf, hp,
  1317 | 							 verts, nverts, tris,
  1318 | 							 edges, samples))
  1319 | 		{
  1320 | 			return false;
  1321 | 		}
  1322 | 		
  1323 | 		// Move detail verts to world space.
  1324 | 		for (int j = 0; j < nverts; ++j)
  1325 | 		{
  1326 | 			verts[j*3+0] += orig[0];
  1327 | 			verts[j*3+1] += orig[1] + chf.ch; // Is this offset necessary?
  1328 | 			verts[j*3+2] += orig[2];
  1329 | 		}
  1330 | 		// Offset poly too, will be used to flag checking.
  1331 | 		for (int j = 0; j < npoly; ++j)
  1332 | 		{
  1333 | 			poly[j*3+0] += orig[0];
  1334 | 			poly[j*3+1] += orig[1];
  1335 | 			poly[j*3+2] += orig[2];
  1336 | 		}
  1337 | 		
  1338 | 		// Store detail submesh.
  1339 | 		const int ntris = static_cast<int>(tris.size()) / 4;
  1340 | 		
  1341 | 		dmesh.meshes[i*4+0] = (unsigned int)dmesh.nverts;
  1342 | 		dmesh.meshes[i*4+1] = (unsigned int)nverts;
  1343 | 		dmesh.meshes[i*4+2] = (unsigned int)dmesh.ntris;
  1344 | 		dmesh.meshes[i*4+3] = (unsigned int)ntris;
  1345 | 		
  1346 | 		// Store vertices, allocate more memory if necessary.
  1347 | 		if (dmesh.nverts+nverts > vcap)
  1348 | 		{
  1349 | 			while (dmesh.nverts+nverts > vcap)
  1350 | 				vcap += 256;
  1351 | 			
  1352 | 			float* newv = (float*)rcAlloc(sizeof(float)*vcap*3, RC_ALLOC_PERM);
  1353 | 			if (!newv)
  1354 | 			{
  1355 | 				ctx->log(RC_LOG_ERROR, "rcBuildPolyMeshDetail: Out of memory 'newv' (%d).", vcap*3);
  1356 | 				return false;
  1357 | 			}
  1358 | 			if (dmesh.nverts)
> 1359 | 				memcpy(newv, dmesh.verts, sizeof(float)*3*dmesh.nverts);
  1360 | 			rcFree(dmesh.verts);
  1361 | 			dmesh.verts = newv;
  1362 | 		}
  1363 | 		for (int j = 0; j < nverts; ++j)
  1364 | 		{
  1365 | 			dmesh.verts[dmesh.nverts*3+0] = verts[j*3+0];
  1366 | 			dmesh.verts[dmesh.nverts*3+1] = verts[j*3+1];
  1367 | 			dmesh.verts[dmesh.nverts*3+2] = verts[j*3+2];
  1368 | 			dmesh.nverts++;
  1369 | 		}
  1370 | 		
  1371 | 		// Store triangles, allocate more memory if necessary.
  1372 | 		if (dmesh.ntris+ntris > tcap)
  1373 | 		{
  1374 | 			while (dmesh.ntris+ntris > tcap)
  1375 | 				tcap += 256;
  1376 | 			unsigned char* newt = (unsigned char*)rcAlloc(sizeof(unsigned char)*tcap*4, RC_ALLOC_PERM);
  1377 | 			if (!newt)
  1378 | 			{
  1379 | 				ctx->log(RC_LOG_ERROR, "rcBuildPolyMeshDetail: Out of memory 'newt' (%d).", tcap*4);
  1380 | 				return false;
  1381 | 			}
  1382 | 			if (dmesh.ntris)
  1383 | 				memcpy(newt, dmesh.tris, sizeof(unsigned char)*4*dmesh.ntris);
  1384 | 			rcFree(dmesh.tris);
  1385 | 			dmesh.tris = newt;
  1386 | 		}
  1387 | 		for (int j = 0; j < ntris; ++j)
  1388 | 		{
  1389 | 			const int* t = &tris[j*4];
  1390 | 			dmesh.tris[dmesh.ntris*4+0] = (unsigned char)t[0];
  1391 | 			dmesh.tris[dmesh.ntris*4+1] = (unsigned char)t[1];
  1392 | 			dmesh.tris[dmesh.ntris*4+2] = (unsigned char)t[2];
  1393 | 			dmesh.tris[dmesh.ntris*4+3] = (unsigned char)t[3];
  1394 | 			dmesh.ntris++;
  1395 | 		}
  1396 | 	}
  1397 | 	
  1398 | 	return true;
  1399 | }
```

### Referenced Macro / Sibling Context
- Declaration `rcMax` (`Recast/Include/Recast.h:664`):
```cpp
template<class T> inline T rcMax(T a, T b) { return a > b ? a : b; }

/// Returns the absolute value.
/// @param[in]		a	The value.
/// @return The absolute value of the specified value.
template<class T> inline T rcAbs(T a) { return a < 0 ? -a : a; }

/// Returns the square of the value.
```

---
## HLD-045 — `Detour/Include/DetourNavMeshQuery.h:98` (`CPP`)
- **Enclosing Function**: `setAreaCost` | **Card SHA-256**: `a868eab0df9e044303982bfa475ac41a43b0b467b289f728e7cad7971dc9b3e1`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `Inherited CMake flags (sample TU DebugDraw.cpp): /usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DebugUtils/Include -I<repo>/Recast/Include -I<repo>/Detour/Include -I<repo>/DetourTileCache/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DebugUtils.dir/Source/DebugDraw.cpp.o -c <repo>/DebugUtils/Source/DebugDraw.cpp`
- **Top File Includes**: `#include "DetourNavMesh.h"`, `#include "DetourStatus.h"`

### Source Context (lines 83-113; `>` marks flagged lines 98-98)
```cpp
    83 | 				  const dtPolyRef curRef, const dtMeshTile* curTile, const dtPoly* curPoly,
    84 | 				  const dtPolyRef nextRef, const dtMeshTile* nextTile, const dtPoly* nextPoly) const;
    85 | #endif
    86 | 
    87 | 	/// @name Getters and setters for the default implementation data.
    88 | 	///@{
    89 | 
    90 | 	/// Returns the traversal cost of the area.
    91 | 	///  @param[in]		i		The id of the area.
    92 | 	/// @returns The traversal cost of the area.
    93 | 	inline float getAreaCost(const int i) const { return m_areaCost[i]; }
    94 | 
    95 | 	/// Sets the traversal cost of the area.
    96 | 	///  @param[in]		i		The id of the area.
    97 | 	///  @param[in]		cost	The new cost of traversing the area.
>   98 | 	inline void setAreaCost(const int i, const float cost) { m_areaCost[i] = cost; } 
    99 | 
   100 | 	/// Returns the include flags for the filter.
   101 | 	/// Any polygons that include one or more of these flags will be
   102 | 	/// included in the operation.
   103 | 	inline unsigned short getIncludeFlags() const { return m_includeFlags; }
   104 | 
   105 | 	/// Sets the include flags for the filter.
   106 | 	/// @param[in]		flags	The new flags.
   107 | 	inline void setIncludeFlags(const unsigned short flags) { m_includeFlags = flags; }
   108 | 
   109 | 	/// Returns the exclude flags for the filter.
   110 | 	/// Any polygons that include one ore more of these flags will be
   111 | 	/// excluded from the operation.
   112 | 	inline unsigned short getExcludeFlags() const { return m_excludeFlags; }
   113 | 
```

---
## HLD-046 — `Recast/Source/RecastRegion.cpp:1378` (`CPP`)
- **Enclosing Function**: `rcBuildRegionsMonotone` | **Card SHA-256**: `a33cd495e004502add71f03c56b8ae06c0a28efc03a38101b35abb2f5221255d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Recast/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Recast.dir/Source/RecastRegion.cpp.o -c <repo>/Recast/Source/RecastRegion.cpp`
- **Top File Includes**: `#include <float.h>`, `#include <math.h>`, `#include <string.h>`, `#include <stdlib.h>`, `#include <stdio.h>`, `#include "Recast.h"`

### Source Context (lines 1361-1513; `>` marks flagged lines 1378-1378)
```cpp
  1361 | bool rcBuildRegionsMonotone(rcContext* ctx, rcCompactHeightfield& chf,
  1362 | 							const int borderSize, const int minRegionArea, const int mergeRegionArea)
  1363 | {
  1364 | 	rcAssert(ctx);
  1365 | 	
  1366 | 	rcScopedTimer timer(ctx, RC_TIMER_BUILD_REGIONS);
  1367 | 	
  1368 | 	const int w = chf.width;
  1369 | 	const int h = chf.height;
  1370 | 	unsigned short id = 1;
  1371 | 	
  1372 | 	rcScopedDelete<unsigned short> srcReg((unsigned short*)rcAlloc(sizeof(unsigned short)*chf.spanCount, RC_ALLOC_TEMP));
  1373 | 	if (!srcReg)
  1374 | 	{
  1375 | 		ctx->log(RC_LOG_ERROR, "rcBuildRegionsMonotone: Out of memory 'src' (%d).", chf.spanCount);
  1376 | 		return false;
  1377 | 	}
> 1378 | 	memset(srcReg,0,sizeof(unsigned short)*chf.spanCount);
  1379 | 
  1380 | 	const int nsweeps = rcMax(chf.width,chf.height);
  1381 | 	rcScopedDelete<rcSweepSpan> sweeps((rcSweepSpan*)rcAlloc(sizeof(rcSweepSpan)*nsweeps, RC_ALLOC_TEMP));
  1382 | 	if (!sweeps)
  1383 | 	{
  1384 | 		ctx->log(RC_LOG_ERROR, "rcBuildRegionsMonotone: Out of memory 'sweeps' (%d).", nsweeps);
  1385 | 		return false;
  1386 | 	}
  1387 | 	
  1388 | 	
  1389 | 	// Mark border regions.
  1390 | 	if (borderSize > 0)
  1391 | 	{
  1392 | 		// Make sure border will not overflow.
  1393 | 		const int bw = rcMin(w, borderSize);
  1394 | 		const int bh = rcMin(h, borderSize);
  1395 | 		// Paint regions
  1396 | 		paintRectRegion(0, bw, 0, h, id|RC_BORDER_REG, chf, srcReg); id++;
  1397 | 		paintRectRegion(w-bw, w, 0, h, id|RC_BORDER_REG, chf, srcReg); id++;
  1398 | 		paintRectRegion(0, w, 0, bh, id|RC_BORDER_REG, chf, srcReg); id++;
  1399 | 		paintRectRegion(0, w, h-bh, h, id|RC_BORDER_REG, chf, srcReg); id++;
  1400 | 	}
  1401 | 
  1402 | 	chf.borderSize = borderSize;
  1403 | 	
  1404 | 	rcTempVector<int> prev(256);
  1405 | 
  1406 | 	// Sweep one line at a time.
  1407 | 	for (int y = borderSize; y < h-borderSize; ++y)
  1408 | 	{
  1409 | 		// Collect spans from this row.
  1410 | 		prev.resize(id+1);
  1411 | 		memset(&prev[0],0,sizeof(int)*id);
  1412 | 		unsigned short rid = 1;
  1413 | 		
  1414 | 		for (int x = borderSize; x < w-borderSize; ++x)
  1415 | 		{
  1416 | 			const rcCompactCell& c = chf.cells[x+y*w];
  1417 | 			
  1418 | 			for (int i = (int)c.index, ni = (int)(c.index+c.count); i < ni; ++i)
  1419 | 			{
  1420 | 				const rcCompactSpan& s = chf.spans[i];
  1421 | 				if (chf.areas[i] == RC_NULL_AREA) continue;
  1422 | 				
  1423 | 				// -x
  1424 | 				unsigned short previd = 0;
  1425 | 				if (rcGetCon(s, 0) != RC_NOT_CONNECTED)
  1426 | 				{
  1427 | 					const int ax = x + rcGetDirOffsetX(0);
  1428 | 					const int ay = y + rcGetDirOffsetY(0);
  1429 | 					const int ai = (int)chf.cells[ax+ay*w].index + rcGetCon(s, 0);
  1430 | 					if ((srcReg[ai] & RC_BORDER_REG) == 0 && chf.areas[i] == chf.areas[ai])
  1431 | 						previd = srcReg[ai];
  1432 | 				}
  1433 | 				
  1434 | 				if (!previd)
  1435 | 				{
  1436 | 					previd = rid++;
  1437 | 					sweeps[previd].rid = previd;
  1438 | 					sweeps[previd].ns = 0;
  1439 | 					sweeps[previd].nei = 0;
  1440 | 				}
  1441 | 
  1442 | 				// -y
  1443 | 				if (rcGetCon(s,3) != RC_NOT_CONNECTED)
  1444 | 				{
  1445 | 					const int ax = x + rcGetDirOffsetX(3);
  1446 | 					const int ay = y + rcGetDirOffsetY(3);
  1447 | 					const int ai = (int)chf.cells[ax+ay*w].index + rcGetCon(s, 3);
  1448 | 					if (srcReg[ai] && (srcReg[ai] & RC_BORDER_REG) == 0 && chf.areas[i] == chf.areas[ai])
  1449 | 					{
  1450 | 						unsigned short nr = srcReg[ai];
  1451 | 						if (!sweeps[previd].nei || sweeps[previd].nei == nr)
  1452 | 						{
  1453 | 							sweeps[previd].nei = nr;
  1454 | 							sweeps[previd].ns++;
  1455 | 							prev[nr]++;
  1456 | 						}
  1457 | 						else
  1458 | 						{
  1459 | 							sweeps[previd].nei = RC_NULL_NEI;
  1460 | 						}
  1461 | 					}
  1462 | 				}
  1463 | 
  1464 | 				srcReg[i] = previd;
  1465 | 			}
  1466 | 		}
  1467 | 		
  1468 | 		// Create unique ID.
  1469 | 		for (int i = 1; i < rid; ++i)
  1470 | 		{
  1471 | 			if (sweeps[i].nei != RC_NULL_NEI && sweeps[i].nei != 0 &&
  1472 | 				prev[sweeps[i].nei] == (int)sweeps[i].ns)
  1473 | 			{
  1474 | 				sweeps[i].id = sweeps[i].nei;
  1475 | 			}
  1476 | 			else
  1477 | 			{
  1478 | 				sweeps[i].id = id++;
  1479 | 			}
  1480 | 		}
  1481 | 		
  1482 | 		// Remap IDs
  1483 | 		for (int x = borderSize; x < w-borderSize; ++x)
  1484 | 		{
  1485 | 			const rcCompactCell& c = chf.cells[x+y*w];
  1486 | 			
  1487 | 			for (int i = (int)c.index, ni = (int)(c.index+c.count); i < ni; ++i)
  1488 | 			{
  1489 | 				if (srcReg[i] > 0 && srcReg[i] < rid)
  1490 | 					srcReg[i] = sweeps[srcReg[i]].id;
  1491 | 			}
  1492 | 		}
  1493 | 	}
  1494 | 
  1495 | 
  1496 | 	{
  1497 | 		rcScopedTimer timerFilter(ctx, RC_TIMER_BUILD_REGIONS_FILTER);
  1498 | 
  1499 | 		// Merge regions and filter out small regions.
  1500 | 		rcTempVector<int> overlaps;
  1501 | 		chf.maxRegions = id;
  1502 | 		if (!mergeAndFilterRegions(ctx, minRegionArea, mergeRegionArea, chf.maxRegions, chf, srcReg, overlaps))
  1503 | 			return false;
  1504 | 
  1505 | 		// Monotone partitioning does not generate overlapping regions.
  1506 | 	}
  1507 | 	
  1508 | 	// Store the result out.
  1509 | 	for (int i = 0; i < chf.spanCount; ++i)
  1510 | 		chf.spans[i].reg = srcReg[i];
  1511 | 
  1512 | 	return true;
  1513 | }
```

### Referenced Macro / Sibling Context
- Declaration `rcAlloc` (`Recast/Include/RecastAlloc.h:58`):
```cpp
void* rcAlloc(size_t size, rcAllocHint hint);

/// Deallocates a memory block.  If @p ptr is NULL, this does nothing.
/// @warning This function leaves the value of @p ptr unchanged.  So it still
/// points to the same (now invalid) location, and not to null.
/// @param[in]    ptr  A pointer to a memory block previously allocated using #rcAlloc.
/// @see rcAlloc, rcAllocSetCustom
void rcFree(void* ptr);
```
- Declaration `log` (`Recast/Source/Recast.cpp:58`):
```cpp
void rcContext::log(const rcLogCategory category, const char* format, ...)
{
	if (!m_logEnabled)
	{
		return;
	}
	static const int MSG_SIZE = 512;
	char msg[MSG_SIZE];
```
- Declaration `rcMax` (`Recast/Include/Recast.h:664`):
```cpp
template<class T> inline T rcMax(T a, T b) { return a > b ? a : b; }

/// Returns the absolute value.
/// @param[in]		a	The value.
/// @return The absolute value of the specified value.
template<class T> inline T rcAbs(T a) { return a < 0 ? -a : a; }

/// Returns the square of the value.
```

---
## HLD-047 — `Detour/Source/DetourNavMeshQuery.cpp:1510` (`CPP`)
- **Enclosing Function**: `dtNavMeshQuery::finalizeSlicedFindPath` | **Card SHA-256**: `004feeb439b27f39b086690624645ef901afb567eab4bd02eee112e15fd071f4`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Detour.dir/Source/DetourNavMeshQuery.cpp.o -c <repo>/Detour/Source/DetourNavMeshQuery.cpp`
- **Top File Includes**: `#include <float.h>`, `#include <string.h>`, `#include "DetourNavMeshQuery.h"`, `#include "DetourNavMesh.h"`, `#include "DetourNode.h"`, `#include "DetourCommon.h"`

### Source Context (lines 1497-1585; `>` marks flagged lines 1510-1510)
```cpp
  1497 | dtStatus dtNavMeshQuery::finalizeSlicedFindPath(dtPolyRef* path, int* pathCount, const int maxPath)
  1498 | {
  1499 | 	if (!pathCount)
  1500 | 		return DT_FAILURE | DT_INVALID_PARAM;
  1501 | 
  1502 | 	*pathCount = 0;
  1503 | 
  1504 | 	if (!path || maxPath <= 0)
  1505 | 		return DT_FAILURE | DT_INVALID_PARAM;
  1506 | 	
  1507 | 	if (dtStatusFailed(m_query.status))
  1508 | 	{
  1509 | 		// Reset query.
> 1510 | 		memset(&m_query, 0, sizeof(dtQueryData));
  1511 | 		return DT_FAILURE;
  1512 | 	}
  1513 | 
  1514 | 	int n = 0;
  1515 | 
  1516 | 	if (m_query.startRef == m_query.endRef)
  1517 | 	{
  1518 | 		// Special case: the search starts and ends at same poly.
  1519 | 		path[n++] = m_query.startRef;
  1520 | 	}
  1521 | 	else
  1522 | 	{
  1523 | 		// Reverse the path.
  1524 | 		dtAssert(m_query.lastBestNode);
  1525 | 		
  1526 | 		if (m_query.lastBestNode->id != m_query.endRef)
  1527 | 			m_query.status |= DT_PARTIAL_RESULT;
  1528 | 		
  1529 | 		dtNode* prev = 0;
  1530 | 		dtNode* node = m_query.lastBestNode;
  1531 | 		int prevRay = 0;
  1532 | 		do
  1533 | 		{
  1534 | 			dtNode* next = m_nodePool->getNodeAtIdx(node->pidx);
  1535 | 			node->pidx = m_nodePool->getNodeIdx(prev);
  1536 | 			prev = node;
  1537 | 			int nextRay = node->flags & DT_NODE_PARENT_DETACHED; // keep track of whether parent is not adjacent (i.e. due to raycast shortcut)
  1538 | 			node->flags = (node->flags & ~DT_NODE_PARENT_DETACHED) | prevRay; // and store it in the reversed path's node
  1539 | 			prevRay = nextRay;
  1540 | 			node = next;
  1541 | 		}
  1542 | 		while (node);
  1543 | 		
  1544 | 		// Store path
  1545 | 		node = prev;
  1546 | 		do
  1547 | 		{
  1548 | 			dtNode* next = m_nodePool->getNodeAtIdx(node->pidx);
  1549 | 			dtStatus status = 0;
  1550 | 			if (node->flags & DT_NODE_PARENT_DETACHED)
  1551 | 			{
  1552 | 				float t, normal[3];
  1553 | 				int m;
  1554 | 				status = raycast(node->id, node->pos, next->pos, m_query.filter, &t, normal, path+n, &m, maxPath-n);
  1555 | 				n += m;
  1556 | 				// raycast ends on poly boundary and the path might include the next poly boundary.
  1557 | 				if (path[n-1] == next->id)
  1558 | 					n--; // remove to avoid duplicates
  1559 | 			}
  1560 | 			else
  1561 | 			{
  1562 | 				path[n++] = node->id;
  1563 | 				if (n >= maxPath)
  1564 | 					status = DT_BUFFER_TOO_SMALL;
  1565 | 			}
  1566 | 
  1567 | 			if (status & DT_STATUS_DETAIL_MASK)
  1568 | 			{
  1569 | 				m_query.status |= status & DT_STATUS_DETAIL_MASK;
  1570 | 				break;
  1571 | 			}
  1572 | 			node = next;
  1573 | 		}
  1574 | 		while (node);
  1575 | 	}
  1576 | 	
  1577 | 	const dtStatus details = m_query.status & DT_STATUS_DETAIL_MASK;
  1578 | 
  1579 | 	// Reset query.
  1580 | 	memset(&m_query, 0, sizeof(dtQueryData));
  1581 | 	
  1582 | 	*pathCount = n;
  1583 | 	
  1584 | 	return DT_SUCCESS | details;
  1585 | }
```

### Referenced Macro / Sibling Context
- Declaration `dtStatusFailed` (`Detour/Include/DetourStatus.h:48`):
```cpp
inline bool dtStatusFailed(dtStatus status)
{
	return (status & DT_FAILURE) != 0;
}

// Returns true of status is in progress.
inline bool dtStatusInProgress(dtStatus status)
{
```

---
## HLD-048 — `DetourTileCache/Source/DetourTileCache.cpp:187` (`CPP`)
- **Enclosing Function**: `dtTileCache::getTilesAt` | **Card SHA-256**: `6769a7be649f0308414ea0cc8eebd448a403e9b209eadbe28aa9353eb645fb59`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DetourTileCache/Include -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DetourTileCache.dir/Source/DetourTileCache.cpp.o -c <repo>/DetourTileCache/Source/DetourTileCache.cpp`
- **Top File Includes**: `#include "DetourTileCache.h"`, `#include "DetourTileCacheBuilder.h"`, `#include "DetourNavMeshBuilder.h"`, `#include "DetourNavMesh.h"`, `#include "DetourCommon.h"`, `#include "DetourMath.h"`

### Source Context (lines 173-193; `>` marks flagged lines 187-187)
```cpp
   173 | int dtTileCache::getTilesAt(const int tx, const int ty, dtCompressedTileRef* tiles, const int maxTiles) const 
   174 | {
   175 | 	int n = 0;
   176 | 	
   177 | 	// Find tile based on hash.
   178 | 	int h = computeTileHash(tx,ty,m_tileLutMask);
   179 | 	dtCompressedTile* tile = m_posLookup[h];
   180 | 	while (tile)
   181 | 	{
   182 | 		if (tile->header &&
   183 | 			tile->header->tx == tx &&
   184 | 			tile->header->ty == ty)
   185 | 		{
   186 | 			if (n < maxTiles)
>  187 | 				tiles[n++] = getTileRef(tile);
   188 | 		}
   189 | 		tile = tile->next;
   190 | 	}
   191 | 	
   192 | 	return n;
   193 | }
```

### Referenced Macro / Sibling Context
- Declaration `getTilesAt` (`Detour/Source/DetourNavMesh.cpp:1100`):
```cpp
int dtNavMesh::getTilesAt(const int x, const int y, dtMeshTile** tiles, const int maxTiles) const
{
	int n = 0;
	
	// Find tile based on hash.
	int h = computeTileHash(x,y,m_tileLutMask);
	dtMeshTile* tile = m_posLookup[h];
	while (tile)
```
- Declaration `computeTileHash` (`DetourTileCache/Source/DetourTileCache.cpp:34`):
```cpp
inline int computeTileHash(int x, int y, const int mask)
{
	const unsigned int h1 = 0x8da6b343; // Large multiplicative constants;
	const unsigned int h2 = 0xd8163841; // here arbitrarily chosen primes
	unsigned int n = h1 * x + h2 * y;
	return (int)(n & mask);
}

```
- Declaration `getTileRef` (`DetourTileCache/Source/DetourTileCache.cpp:214`):
```cpp
dtCompressedTileRef dtTileCache::getTileRef(const dtCompressedTile* tile) const
{
	if (!tile) return 0;
	const unsigned int it = (unsigned int)(tile - m_tiles);
	return (dtCompressedTileRef)encodeTileId(tile->salt, it);
}

dtObstacleRef dtTileCache::getObstacleRef(const dtTileCacheObstacle* ob) const
```

---
## HLD-049 — `Recast/Source/RecastLayers.cpp:121` (`CPP`)
- **Enclosing Function**: `rcBuildHeightfieldLayers` | **Card SHA-256**: `b3359cc989a5f7b9232a21ab1fc606b994cf15fc82d24b089f7f7925369ddf0a`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Recast/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Recast.dir/Source/RecastLayers.cpp.o -c <repo>/Recast/Source/RecastLayers.cpp`
- **Top File Includes**: `#include <float.h>`, `#include <math.h>`, `#include <string.h>`, `#include <stdlib.h>`, `#include <stdio.h>`, `#include "Recast.h"`

### Source Context (lines 104-656; `>` marks flagged lines 121-121)
```cpp
   104 | bool rcBuildHeightfieldLayers(rcContext* ctx, const rcCompactHeightfield& chf,
   105 | 							  const int borderSize, const int walkableHeight,
   106 | 							  rcHeightfieldLayerSet& lset)
   107 | {
   108 | 	rcAssert(ctx);
   109 | 	
   110 | 	rcScopedTimer timer(ctx, RC_TIMER_BUILD_LAYERS);
   111 | 	
   112 | 	const int w = chf.width;
   113 | 	const int h = chf.height;
   114 | 	
   115 | 	rcScopedDelete<unsigned char> srcReg((unsigned char*)rcAlloc(sizeof(unsigned char)*chf.spanCount, RC_ALLOC_TEMP));
   116 | 	if (!srcReg)
   117 | 	{
   118 | 		ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: Out of memory 'srcReg' (%d).", chf.spanCount);
   119 | 		return false;
   120 | 	}
>  121 | 	memset(srcReg,0xff,sizeof(unsigned char)*chf.spanCount);
   122 | 	
   123 | 	const int nsweeps = chf.width;
   124 | 	rcScopedDelete<rcLayerSweepSpan> sweeps((rcLayerSweepSpan*)rcAlloc(sizeof(rcLayerSweepSpan)*nsweeps, RC_ALLOC_TEMP));
   125 | 	if (!sweeps)
   126 | 	{
   127 | 		ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: Out of memory 'sweeps' (%d).", nsweeps);
   128 | 		return false;
   129 | 	}
   130 | 	
   131 | 	
   132 | 	// Partition walkable area into monotone regions.
   133 | 	int prevCount[256];
   134 | 	unsigned char regId = 0;
   135 | 
   136 | 	for (int y = borderSize; y < h-borderSize; ++y)
   137 | 	{
   138 | 		memset(prevCount,0,sizeof(int)*regId);
   139 | 		unsigned char sweepId = 0;
   140 | 		
   141 | 		for (int x = borderSize; x < w-borderSize; ++x)
   142 | 		{
   143 | 			const rcCompactCell& c = chf.cells[x+y*w];
   144 | 			
   145 | 			for (int i = (int)c.index, ni = (int)(c.index+c.count); i < ni; ++i)
   146 | 			{
   147 | 				const rcCompactSpan& s = chf.spans[i];
   148 | 				if (chf.areas[i] == RC_NULL_AREA) continue;
   149 | 
   150 | 				unsigned char sid = 0xff;
   151 | 
   152 | 				// -x
   153 | 				if (rcGetCon(s, 0) != RC_NOT_CONNECTED)
   154 | 				{
   155 | 					const int ax = x + rcGetDirOffsetX(0);
   156 | 					const int ay = y + rcGetDirOffsetY(0);
   157 | 					const int ai = (int)chf.cells[ax+ay*w].index + rcGetCon(s, 0);
   158 | 					if (chf.areas[ai] != RC_NULL_AREA && srcReg[ai] != 0xff)
   159 | 						sid = srcReg[ai];
   160 | 				}
   161 | 				
   162 | 				if (sid == 0xff)
   163 | 				{
   164 | 					sid = sweepId++;
   165 | 					sweeps[sid].nei = 0xff;
   166 | 					sweeps[sid].ns = 0;
   167 | 				}
   168 | 				
   169 | 				// -y
   170 | 				if (rcGetCon(s,3) != RC_NOT_CONNECTED)
   171 | 				{
   172 | 					const int ax = x + rcGetDirOffsetX(3);
   173 | 					const int ay = y + rcGetDirOffsetY(3);
   174 | 					const int ai = (int)chf.cells[ax+ay*w].index + rcGetCon(s, 3);
   175 | 					const unsigned char nr = srcReg[ai];
   176 | 					if (nr != 0xff)
   177 | 					{
   178 | 						// Set neighbour when first valid neighbour is encoutered.
   179 | 						if (sweeps[sid].ns == 0)
   180 | 							sweeps[sid].nei = nr;
   181 | 						
   182 | 						if (sweeps[sid].nei == nr)
   183 | 						{
   184 | 							// Update existing neighbour
   185 | 							sweeps[sid].ns++;
   186 | 							prevCount[nr]++;
   187 | 						}
   188 | 						else
   189 | 						{
   190 | 							// This is hit if there is nore than one neighbour.
   191 | 							// Invalidate the neighbour.
   192 | 							sweeps[sid].nei = 0xff;
   193 | 						}
   194 | 					}
   195 | 				}
   196 | 				
   197 | 				srcReg[i] = sid;
   198 | 			}
   199 | 		}
   200 | 		
   201 | 		// Create unique ID.
   202 | 		for (int i = 0; i < sweepId; ++i)
   203 | 		{
   204 | 			// If the neighbour is set and there is only one continuous connection to it,
   205 | 			// the sweep will be merged with the previous one, else new region is created.
   206 | 			if (sweeps[i].nei != 0xff && prevCount[sweeps[i].nei] == (int)sweeps[i].ns)
   207 | 			{
   208 | 				sweeps[i].id = sweeps[i].nei;
   209 | 			}
   210 | 			else
   211 | 			{
   212 | 				if (regId == 255)
   213 | 				{
   214 | 					ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: Region ID overflow.");
   215 | 					return false;
   216 | 				}
   217 | 				sweeps[i].id = regId++;
   218 | 			}
   219 | 		}
   220 | 		
   221 | 		// Remap local sweep ids to region ids.
   222 | 		for (int x = borderSize; x < w-borderSize; ++x)
   223 | 		{
   224 | 			const rcCompactCell& c = chf.cells[x+y*w];
   225 | 			for (int i = (int)c.index, ni = (int)(c.index+c.count); i < ni; ++i)
   226 | 			{
   227 | 				if (srcReg[i] != 0xff)
   228 | 					srcReg[i] = sweeps[srcReg[i]].id;
   229 | 			}
   230 | 		}
   231 | 	}
   232 | 
   233 | 	// Allocate and init layer regions.
   234 | 	const int nregs = (int)regId;
   235 | 	rcScopedDelete<rcLayerRegion> regs((rcLayerRegion*)rcAlloc(sizeof(rcLayerRegion)*nregs, RC_ALLOC_TEMP));
   236 | 	if (!regs)
   237 | 	{
   238 | 		ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: Out of memory 'regs' (%d).", nregs);
   239 | 		return false;
   240 | 	}
   241 | 	memset(regs, 0, sizeof(rcLayerRegion)*nregs);
   242 | 	for (int i = 0; i < nregs; ++i)
   243 | 	{
   244 | 		regs[i].layerId = 0xff;
   245 | 		regs[i].ymin = 0xffff;
   246 | 		regs[i].ymax = 0;
   247 | 	}
   248 | 	
   249 | 	// Find region neighbours and overlapping regions.
   250 | 	for (int y = 0; y < h; ++y)
   251 | 	{
   252 | 		for (int x = 0; x < w; ++x)
   253 | 		{
   254 | 			const rcCompactCell& c = chf.cells[x+y*w];
   255 | 			
   256 | 			unsigned char lregs[RC_MAX_LAYERS];
   257 | 			int nlregs = 0;
   258 | 			
   259 | 			for (int i = (int)c.index, ni = (int)(c.index+c.count); i < ni; ++i)
   260 | 			{
   261 | 				const rcCompactSpan& s = chf.spans[i];
   262 | 				const unsigned char ri = srcReg[i];
   263 | 				if (ri == 0xff) continue;
   264 | 				
   265 | 				regs[ri].ymin = rcMin(regs[ri].ymin, s.y);
   266 | 				regs[ri].ymax = rcMax(regs[ri].ymax, s.y);
   267 | 				
   268 | 				// Collect all region layers.
   269 | 				if (nlregs < RC_MAX_LAYERS)
   270 | 					lregs[nlregs++] = ri;
   271 | 				
   272 | 				// Update neighbours
   273 | 				for (int dir = 0; dir < 4; ++dir)
   274 | 				{
   275 | 					if (rcGetCon(s, dir) != RC_NOT_CONNECTED)
   276 | 					{
   277 | 						const int ax = x + rcGetDirOffsetX(dir);
   278 | 						const int ay = y + rcGetDirOffsetY(dir);
   279 | 						const int ai = (int)chf.cells[ax+ay*w].index + rcGetCon(s, dir);
   280 | 						const unsigned char rai = srcReg[ai];
   281 | 						if (rai != 0xff && rai != ri)
   282 | 						{
   283 | 							// Don't check return value -- if we cannot add the neighbor
   284 | 							// it will just cause a few more regions to be created, which
   285 | 							// is fine.
   286 | 							addUnique(regs[ri].neis, regs[ri].nneis, RC_MAX_NEIS, rai);
   287 | 						}
   288 | 					}
   289 | 				}
   290 | 				
   291 | 			}
   292 | 			
   293 | 			// Update overlapping regions.
   294 | 			for (int i = 0; i < nlregs-1; ++i)
   295 | 			{
   296 | 				for (int j = i+1; j < nlregs; ++j)
   297 | 				{
   298 | 					if (lregs[i] != lregs[j])
   299 | 					{
   300 | 						rcLayerRegion& ri = regs[lregs[i]];
   301 | 						rcLayerRegion& rj = regs[lregs[j]];
   302 | 
   303 | 						if (!addUnique(ri.layers, ri.nlayers, RC_MAX_LAYERS, lregs[j]) ||
   304 | 							!addUnique(rj.layers, rj.nlayers, RC_MAX_LAYERS, lregs[i]))
   305 | 						{
   306 | 							ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: layer overflow (too many overlapping walkable platforms). Try increasing RC_MAX_LAYERS.");
   307 | 							return false;
   308 | 						}
   309 | 					}
   310 | 				}
   311 | 			}
   312 | 			
   313 | 		}
   314 | 	}
   315 | 	
   316 | 	// Create 2D layers from regions.
   317 | 	unsigned char layerId = 0;
   318 | 	
   319 | 	static const int MAX_STACK = 64;
   320 | 	unsigned char stack[MAX_STACK];
   321 | 	int nstack = 0;
   322 | 	
   323 | 	for (int i = 0; i < nregs; ++i)
   324 | 	{
   325 | 		rcLayerRegion& root = regs[i];
   326 | 		// Skip already visited.
   327 | 		if (root.layerId != 0xff)
   328 | 			continue;
   329 | 
   330 | 		// Start search.
   331 | 		root.layerId = layerId;
   332 | 		root.base = 1;
   333 | 		
   334 | 		nstack = 0;
   335 | 		stack[nstack++] = (unsigned char)i;
   336 | 		
   337 | 		while (nstack)
   338 | 		{
   339 | 			// Pop front
   340 | 			rcLayerRegion& reg = regs[stack[0]];
   341 | 			nstack--;
   342 | 			for (int j = 0; j < nstack; ++j)
   343 | 				stack[j] = stack[j+1];
   344 | 			
   345 | 			const int nneis = (int)reg.nneis;
   346 | 			for (int j = 0; j < nneis; ++j)
   347 | 			{
   348 | 				const unsigned char nei = reg.neis[j];
   349 | 				rcLayerRegion& regn = regs[nei];
   350 | 				// Skip already visited.
   351 | 				if (regn.layerId != 0xff)
   352 | 					continue;
   353 | 				// Skip if the neighbour is overlapping root region.
   354 | 				if (contains(root.layers, root.nlayers, nei))
   355 | 					continue;
   356 | 				// Skip if the height range would become too large.
   357 | 				const int ymin = rcMin(root.ymin, regn.ymin);
   358 | 				const int ymax = rcMax(root.ymax, regn.ymax);
   359 | 				if ((ymax - ymin) >= 255)
   360 | 					 continue;
   361 | 
   362 | 				if (nstack < MAX_STACK)
   363 | 				{
   364 | 					// Deepen
   365 | 					stack[nstack++] = (unsigned char)nei;
   366 | 					
   367 | 					// Mark layer id
   368 | 					regn.layerId = layerId;
   369 | 					// Merge current layers to root.
   370 | 					for (int k = 0; k < regn.nlayers; ++k)
   371 | 					{
   372 | 						if (!addUnique(root.layers, root.nlayers, RC_MAX_LAYERS, regn.layers[k]))
   373 | 						{
   374 | 							ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: layer overflow (too many overlapping walkable platforms). Try increasing RC_MAX_LAYERS.");
   375 | 							return false;
   376 | 						}
   377 | 					}
   378 | 					root.ymin = rcMin(root.ymin, regn.ymin);
   379 | 					root.ymax = rcMax(root.ymax, regn.ymax);
   380 | 				}
   381 | 			}
   382 | 		}
   383 | 		
   384 | 		layerId++;
   385 | 	}
   386 | 	
   387 | 	// Merge non-overlapping regions that are close in height.
   388 | 	const unsigned short mergeHeight = (unsigned short)walkableHeight * 4;
   389 | 	
   390 | 	for (int i = 0; i < nregs; ++i)
   391 | 	{
   392 | 		rcLayerRegion& ri = regs[i];
   393 | 		if (!ri.base) continue;
   394 | 		
   395 | 		unsigned char newId = ri.layerId;
   396 | 		
   397 | 		for (;;)
   398 | 		{
   399 | 			unsigned char oldId = 0xff;
   400 | 			
   401 | 			for (int j = 0; j < nregs; ++j)
   402 | 			{
   403 | 				if (i == j) continue;
   404 | 				rcLayerRegion& rj = regs[j];
   405 | 				if (!rj.base) continue;
   406 | 				
   407 | 				// Skip if the regions are not close to each other.
   408 | 				if (!overlapRange(ri.ymin,ri.ymax+mergeHeight, rj.ymin,rj.ymax+mergeHeight))
   409 | 					continue;
   410 | 				// Skip if the height range would become too large.
   411 | 				const int ymin = rcMin(ri.ymin, rj.ymin);
   412 | 				const int ymax = rcMax(ri.ymax, rj.ymax);
   413 | 				if ((ymax - ymin) >= 255)
   414 | 				  continue;
   415 | 						  
   416 | 				// Make sure that there is no overlap when merging 'ri' and 'rj'.
   417 | 				bool overlap = false;
   418 | 				// Iterate over all regions which have the same layerId as 'rj'
   419 | 				for (int k = 0; k < nregs; ++k)
   420 | 				{
   421 | 					if (regs[k].layerId != rj.layerId)
   422 | 						continue;
   423 | 					// Check if region 'k' is overlapping region 'ri'
   424 | 					// Index to 'regs' is the same as region id.
   425 | 					if (contains(ri.layers,ri.nlayers, (unsigned char)k))
   426 | 					{
   427 | 						overlap = true;
   428 | 						break;
   429 | 					}
   430 | 				}
   431 | 				// Cannot merge of regions overlap.
   432 | 				if (overlap)
   433 | 					continue;
   434 | 				
   435 | 				// Can merge i and j.
   436 | 				oldId = rj.layerId;
   437 | 				break;
   438 | 			}
   439 | 			
   440 | 			// Could not find anything to merge with, stop.
   441 | 			if (oldId == 0xff)
   442 | 				break;
   443 | 			
   444 | 			// Merge
   445 | 			for (int j = 0; j < nregs; ++j)
   446 | 			{
   447 | 				rcLayerRegion& rj = regs[j];
   448 | 				if (rj.layerId == oldId)
   449 | 				{
   450 | 					rj.base = 0;
   451 | 					// Remap layerIds.
   452 | 					rj.layerId = newId;
   453 | 					// Add overlaid layers from 'rj' to 'ri'.
   454 | 					for (int k = 0; k < rj.nlayers; ++k)
   455 | 					{
   456 | 						if (!addUnique(ri.layers, ri.nlayers, RC_MAX_LAYERS, rj.layers[k]))
   457 | 						{
   458 | 							ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: layer overflow (too many overlapping walkable platforms). Try increasing RC_MAX_LAYERS.");
   459 | 							return false;
   460 | 						}
   461 | 					}
   462 | 
   463 | 					// Update height bounds.
   464 | 					ri.ymin = rcMin(ri.ymin, rj.ymin);
   465 | 					ri.ymax = rcMax(ri.ymax, rj.ymax);
   466 | 				}
   467 | 			}
   468 | 		}
   469 | 	}
   470 | 	
   471 | 	// Compact layerIds
   472 | 	unsigned char remap[256];
   473 | 	memset(remap, 0, 256);
   474 | 
   475 | 	// Find number of unique layers.
   476 | 	layerId = 0;
   477 | 	for (int i = 0; i < nregs; ++i)
   478 | 		remap[regs[i].layerId] = 1;
   479 | 	for (int i = 0; i < 256; ++i)
   480 | 	{
   481 | 		if (remap[i])
   482 | 			remap[i] = layerId++;
   483 | 		else
   484 | 			remap[i] = 0xff;
   485 | 	}
   486 | 	// Remap ids.
   487 | 	for (int i = 0; i < nregs; ++i)
   488 | 		regs[i].layerId = remap[regs[i].layerId];
   489 | 	
   490 | 	// No layers, return empty.
   491 | 	if (layerId == 0)
   492 | 		return true;
   493 | 	
   494 | 	// Create layers.
   495 | 	rcAssert(lset.layers == 0);
   496 | 	
   497 | 	const int lw = w - borderSize*2;
   498 | 	const int lh = h - borderSize*2;
   499 | 
   500 | 	// Build contracted bbox for layers.
   501 | 	float bmin[3], bmax[3];
   502 | 	rcVcopy(bmin, chf.bmin);
   503 | 	rcVcopy(bmax, chf.bmax);
   504 | 	bmin[0] += borderSize*chf.cs;
   505 | 	bmin[2] += borderSize*chf.cs;
   506 | 	bmax[0] -= borderSize*chf.cs;
   507 | 	bmax[2] -= borderSize*chf.cs;
   508 | 	
   509 | 	lset.nlayers = (int)layerId;
   510 | 	
   511 | 	lset.layers = (rcHeightfieldLayer*)rcAlloc(sizeof(rcHeightfieldLayer)*lset.nlayers, RC_ALLOC_PERM);
   512 | 	if (!lset.layers)
   513 | 	{
   514 | 		ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: Out of memory 'layers' (%d).", lset.nlayers);
   515 | 		return false;
   516 | 	}
   517 | 	memset(lset.layers, 0, sizeof(rcHeightfieldLayer)*lset.nlayers);
   518 | 
   519 | 	
   520 | 	// Store layers.
   521 | 	for (int i = 0; i < lset.nlayers; ++i)
   522 | 	{
   523 | 		unsigned char curId = (unsigned char)i;
   524 | 
   525 | 		rcHeightfieldLayer* layer = &lset.layers[i];
   526 | 
   527 | 		const int gridSize = sizeof(unsigned char)*lw*lh;
   528 | 
   529 | 		layer->heights = (unsigned char*)rcAlloc(gridSize, RC_ALLOC_PERM);
   530 | 		if (!layer->heights)
   531 | 		{
   532 | 			ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: Out of memory 'heights' (%d).", gridSize);
   533 | 			return false;
   534 | 		}
   535 | 		memset(layer->heights, 0xff, gridSize);
   536 | 
   537 | 		layer->areas = (unsigned char*)rcAlloc(gridSize, RC_ALLOC_PERM);
   538 | 		if (!layer->areas)
   539 | 		{
   540 | 			ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: Out of memory 'areas' (%d).", gridSize);
   541 | 			return false;
   542 | 		}
   543 | 		memset(layer->areas, 0, gridSize);
   544 | 
   545 | 		layer->cons = (unsigned char*)rcAlloc(gridSize, RC_ALLOC_PERM);
   546 | 		if (!layer->cons)
   547 | 		{
   548 | 			ctx->log(RC_LOG_ERROR, "rcBuildHeightfieldLayers: Out of memory 'cons' (%d).", gridSize);
   549 | 			return false;
   550 | 		}
   551 | 		memset(layer->cons, 0, gridSize);
   552 | 		
   553 | 		// Find layer height bounds.
   554 | 		int hmin = 0, hmax = 0;
   555 | 		for (int j = 0; j < nregs; ++j)
   556 | 		{
   557 | 			if (regs[j].base && regs[j].layerId == curId)
   558 | 			{
   559 | 				hmin = (int)regs[j].ymin;
   560 | 				hmax = (int)regs[j].ymax;
   561 | 			}
   562 | 		}
   563 | 
   564 | 		layer->width = lw;
   565 | 		layer->height = lh;
   566 | 		layer->cs = chf.cs;
   567 | 		layer->ch = chf.ch;
   568 | 		
   569 | 		// Adjust the bbox to fit the heightfield.
   570 | 		rcVcopy(layer->bmin, bmin);
   571 | 		rcVcopy(layer->bmax, bmax);
   572 | 		layer->bmin[1] = bmin[1] + hmin*chf.ch;
   573 | 		layer->bmax[1] = bmin[1] + hmax*chf.ch;
   574 | 		layer->hmin = hmin;
   575 | 		layer->hmax = hmax;
   576 | 
   577 | 		// Update usable data region.
   578 | 		layer->minx = layer->width;
   579 | 		layer->maxx = 0;
   580 | 		layer->miny = layer->height;
   581 | 		layer->maxy = 0;
   582 | 		
   583 | 		// Copy height and area from compact heightfield. 
   584 | 		for (int y = 0; y < lh; ++y)
   585 | 		{
   586 | 			for (int x = 0; x < lw; ++x)
   587 | 			{
   588 | 				const int cx = borderSize+x;
   589 | 				const int cy = borderSize+y;
   590 | 				const rcCompactCell& c = chf.cells[cx+cy*w];
   591 | 				for (int j = (int)c.index, nj = (int)(c.index+c.count); j < nj; ++j)
   592 | 				{
   593 | 					const rcCompactSpan& s = chf.spans[j];
   594 | 					// Skip unassigned regions.
   595 | 					if (srcReg[j] == 0xff)
   596 | 						continue;
   597 | 					// Skip of does nto belong to current layer.
   598 | 					unsigned char lid = regs[srcReg[j]].layerId;
   599 | 					if (lid != curId)
   600 | 						continue;
   601 | 					
   602 | 					// Update data bounds.
   603 | 					layer->minx = rcMin(layer->minx, x);
   604 | 					layer->maxx = rcMax(layer->maxx, x);
   605 | 					layer->miny = rcMin(layer->miny, y);
   606 | 					layer->maxy = rcMax(layer->maxy, y);
   607 | 					
   608 | 					// Store height and area type.
   609 | 					const int idx = x+y*lw;
   610 | 					layer->heights[idx] = (unsigned char)(s.y - hmin);
   611 | 					layer->areas[idx] = chf.areas[j];
   612 | 					
   613 | 					// Check connection.
   614 | 					unsigned char portal = 0;
   615 | 					unsigned char con = 0;
   616 | 					for (int dir = 0; dir < 4; ++dir)
   617 | 					{
   618 | 						if (rcGetCon(s, dir) != RC_NOT_CONNECTED)
   619 | 						{
   620 | 							const int ax = cx + rcGetDirOffsetX(dir);
   621 | 							const int ay = cy + rcGetDirOffsetY(dir);
   622 | 							const int ai = (int)chf.cells[ax+ay*w].index + rcGetCon(s, dir);
   623 | 							unsigned char alid = srcReg[ai] != 0xff ? regs[srcReg[ai]].layerId : 0xff;
   624 | 							// Portal mask
   625 | 							if (chf.areas[ai] != RC_NULL_AREA && lid != alid)
   626 | 							{
   627 | 								portal |= (unsigned char)(1<<dir);
   628 | 								// Update height so that it matches on both sides of the portal.
   629 | 								const rcCompactSpan& as = chf.spans[ai];
   630 | 								if (as.y > hmin)
   631 | 									layer->heights[idx] = rcMax(layer->heights[idx], (unsigned char)(as.y - hmin));
   632 | 							}
   633 | 							// Valid connection mask
   634 | 							if (chf.areas[ai] != RC_NULL_AREA && lid == alid)
   635 | 							{
   636 | 								const int nx = ax - borderSize;
   637 | 								const int ny = ay - borderSize;
   638 | 								if (nx >= 0 && ny >= 0 && nx < lw && ny < lh)
   639 | 									con |= (unsigned char)(1<<dir);
   640 | 							}
   641 | 						}
   642 | 					}
   643 | 					
   644 | 					layer->cons[idx] = (portal << 4) | con;
   645 | 				}
   646 | 			}
   647 | 		}
   648 | 		
   649 | 		if (layer->minx > layer->maxx)
   650 | 			layer->minx = layer->maxx = 0;
   651 | 		if (layer->miny > layer->maxy)
   652 | 			layer->miny = layer->maxy = 0;
   653 | 	}
   654 | 	
   655 | 	return true;
   656 | }
```

### Referenced Macro / Sibling Context
- Declaration `rcAlloc` (`Recast/Include/RecastAlloc.h:58`):
```cpp
void* rcAlloc(size_t size, rcAllocHint hint);

/// Deallocates a memory block.  If @p ptr is NULL, this does nothing.
/// @warning This function leaves the value of @p ptr unchanged.  So it still
/// points to the same (now invalid) location, and not to null.
/// @param[in]    ptr  A pointer to a memory block previously allocated using #rcAlloc.
/// @see rcAlloc, rcAllocSetCustom
void rcFree(void* ptr);
```
- Declaration `log` (`Recast/Source/Recast.cpp:58`):
```cpp
void rcContext::log(const rcLogCategory category, const char* format, ...)
{
	if (!m_logEnabled)
	{
		return;
	}
	static const int MSG_SIZE = 512;
	char msg[MSG_SIZE];
```

---
## HLD-050 — `Recast/Source/RecastContour.cpp:960` (`CPP`)
- **Enclosing Function**: `rcBuildContours` | **Card SHA-256**: `9a47acb67e2268800f9013ccad88117da4432f1de0c7f093cbc1a0490f0c2438`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Recast/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Recast.dir/Source/RecastContour.cpp.o -c <repo>/Recast/Source/RecastContour.cpp`
- **Top File Includes**: `#include <math.h>`, `#include <string.h>`, `#include <stdio.h>`, `#include <stdlib.h>`, `#include "Recast.h"`, `#include "RecastAlloc.h"`

### Source Context (lines 814-1095; `>` marks flagged lines 960-960)
```cpp
   814 | bool rcBuildContours(rcContext* ctx, const rcCompactHeightfield& chf,
   815 | 					 const float maxError, const int maxEdgeLen,
   816 | 					 rcContourSet& cset, const int buildFlags)
   817 | {
   818 | 	rcAssert(ctx);
   819 | 	
   820 | 	const int w = chf.width;
   821 | 	const int h = chf.height;
   822 | 	const int borderSize = chf.borderSize;
   823 | 	
   824 | 	rcScopedTimer timer(ctx, RC_TIMER_BUILD_CONTOURS);
   825 | 	
   826 | 	rcVcopy(cset.bmin, chf.bmin);
   827 | 	rcVcopy(cset.bmax, chf.bmax);
   828 | 	if (borderSize > 0)
   829 | 	{
   830 | 		// If the heightfield was build with bordersize, remove the offset.
   831 | 		const float pad = borderSize*chf.cs;
   832 | 		cset.bmin[0] += pad;
   833 | 		cset.bmin[2] += pad;
   834 | 		cset.bmax[0] -= pad;
   835 | 		cset.bmax[2] -= pad;
   836 | 	}
   837 | 	cset.cs = chf.cs;
   838 | 	cset.ch = chf.ch;
   839 | 	cset.width = chf.width - chf.borderSize*2;
   840 | 	cset.height = chf.height - chf.borderSize*2;
   841 | 	cset.borderSize = chf.borderSize;
   842 | 	cset.maxError = maxError;
   843 | 	
   844 | 	int maxContours = rcMax((int)chf.maxRegions, 8);
   845 | 	cset.conts = (rcContour*)rcAlloc(sizeof(rcContour)*maxContours, RC_ALLOC_PERM);
   846 | 	if (!cset.conts)
   847 | 		return false;
   848 | 	cset.nconts = 0;
   849 | 	
   850 | 	rcScopedDelete<unsigned char> flags((unsigned char*)rcAlloc(sizeof(unsigned char)*chf.spanCount, RC_ALLOC_TEMP));
   851 | 	if (!flags)
   852 | 	{
   853 | 		ctx->log(RC_LOG_ERROR, "rcBuildContours: Out of memory 'flags' (%d).", chf.spanCount);
   854 | 		return false;
   855 | 	}
   856 | 	
   857 | 	ctx->startTimer(RC_TIMER_BUILD_CONTOURS_TRACE);
   858 | 	
   859 | 	// Mark boundaries.
   860 | 	for (int y = 0; y < h; ++y)
   861 | 	{
   862 | 		for (int x = 0; x < w; ++x)
   863 | 		{
   864 | 			const rcCompactCell& c = chf.cells[x+y*w];
   865 | 			for (int i = (int)c.index, ni = (int)(c.index+c.count); i < ni; ++i)
   866 | 			{
   867 | 				unsigned char res = 0;
   868 | 				const rcCompactSpan& s = chf.spans[i];
   869 | 				if (!chf.spans[i].reg || (chf.spans[i].reg & RC_BORDER_REG))
   870 | 				{
   871 | 					flags[i] = 0;
   872 | 					continue;
   873 | 				}
   874 | 				for (int dir = 0; dir < 4; ++dir)
   875 | 				{
   876 | 					unsigned short r = 0;
   877 | 					if (rcGetCon(s, dir) != RC_NOT_CONNECTED)
   878 | 					{
   879 | 						const int ax = x + rcGetDirOffsetX(dir);
   880 | 						const int ay = y + rcGetDirOffsetY(dir);
   881 | 						const int ai = (int)chf.cells[ax+ay*w].index + rcGetCon(s, dir);
   882 | 						r = chf.spans[ai].reg;
   883 | 					}
   884 | 					if (r == chf.spans[i].reg)
   885 | 						res |= (1 << dir);
   886 | 				}
   887 | 				flags[i] = res ^ 0xf; // Inverse, mark non connected edges.
   888 | 			}
   889 | 		}
   890 | 	}
   891 | 	
   892 | 	ctx->stopTimer(RC_TIMER_BUILD_CONTOURS_TRACE);
   893 | 	
   894 | 	rcTempVector<int> verts(256);
   895 | 	rcTempVector<int> simplified(64);
   896 | 	
   897 | 	for (int y = 0; y < h; ++y)
   898 | 	{
   899 | 		for (int x = 0; x < w; ++x)
   900 | 		{
   901 | 			const rcCompactCell& c = chf.cells[x+y*w];
   902 | 			for (int i = (int)c.index, ni = (int)(c.index+c.count); i < ni; ++i)
   903 | 			{
   904 | 				if (flags[i] == 0 || flags[i] == 0xf)
   905 | 				{
   906 | 					flags[i] = 0;
   907 | 					continue;
   908 | 				}
   909 | 				const unsigned short reg = chf.spans[i].reg;
   910 | 				if (!reg || (reg & RC_BORDER_REG))
   911 | 					continue;
   912 | 				const unsigned char area = chf.areas[i];
   913 | 				
   914 | 				verts.clear();
   915 | 				simplified.clear();
   916 | 				
   917 | 				ctx->startTimer(RC_TIMER_BUILD_CONTOURS_TRACE);
   918 | 				walkContour(x, y, i, chf, flags, verts);
   919 | 				ctx->stopTimer(RC_TIMER_BUILD_CONTOURS_TRACE);
   920 | 				
   921 | 				ctx->startTimer(RC_TIMER_BUILD_CONTOURS_SIMPLIFY);
   922 | 				simplifyContour(verts, simplified, maxError, maxEdgeLen, buildFlags);
   923 | 				removeDegenerateSegments(simplified);
   924 | 				ctx->stopTimer(RC_TIMER_BUILD_CONTOURS_SIMPLIFY);
   925 | 				
   926 | 				
   927 | 				// Store region->contour remap info.
   928 | 				// Create contour.
   929 | 				if (simplified.size()/4 >= 3)
   930 | 				{
   931 | 					if (cset.nconts >= maxContours)
   932 | 					{
   933 | 						// Allocate more contours.
   934 | 						// This happens when a region has holes.
   935 | 						const int oldMax = maxContours;
   936 | 						maxContours *= 2;
   937 | 						rcContour* newConts = (rcContour*)rcAlloc(sizeof(rcContour)*maxContours, RC_ALLOC_PERM);
   938 | 						for (int j = 0; j < cset.nconts; ++j)
   939 | 						{
   940 | 							newConts[j] = cset.conts[j];
   941 | 							// Reset source pointers to prevent data deletion.
   942 | 							cset.conts[j].verts = 0;
   943 | 							cset.conts[j].rverts = 0;
   944 | 						}
   945 | 						rcFree(cset.conts);
   946 | 						cset.conts = newConts;
   947 | 						
   948 | 						ctx->log(RC_LOG_WARNING, "rcBuildContours: Expanding max contours from %d to %d.", oldMax, maxContours);
   949 | 					}
   950 | 					
   951 | 					rcContour* cont = &cset.conts[cset.nconts++];
   952 | 					
   953 | 					cont->nverts = static_cast<int>(simplified.size()) / 4;
   954 | 					cont->verts = (int*)rcAlloc(sizeof(int)*cont->nverts*4, RC_ALLOC_PERM);
   955 | 					if (!cont->verts)
   956 | 					{
   957 | 						ctx->log(RC_LOG_ERROR, "rcBuildContours: Out of memory 'verts' (%d).", cont->nverts);
   958 | 						return false;
   959 | 					}
>  960 | 					memcpy(cont->verts, &simplified[0], sizeof(int)*cont->nverts*4);
   961 | 					if (borderSize > 0)
   962 | 					{
   963 | 						// If the heightfield was build with bordersize, remove the offset.
   964 | 						for (int j = 0; j < cont->nverts; ++j)
   965 | 						{
   966 | 							int* v = &cont->verts[j*4];
   967 | 							v[0] -= borderSize;
   968 | 							v[2] -= borderSize;
   969 | 						}
   970 | 					}
   971 | 					
   972 | 					cont->nrverts = static_cast<int>(verts.size()) / 4;
   973 | 					cont->rverts = static_cast<int*>(rcAlloc(sizeof(int) * cont->nrverts * 4, RC_ALLOC_PERM));
   974 | 					if (!cont->rverts)
   975 | 					{
   976 | 						ctx->log(RC_LOG_ERROR, "rcBuildContours: Out of memory 'rverts' (%d).", cont->nrverts);
   977 | 						return false;
   978 | 					}
   979 | 					memcpy(cont->rverts, &verts[0], sizeof(int)*cont->nrverts*4);
   980 | 					if (borderSize > 0)
   981 | 					{
   982 | 						// If the heightfield was build with bordersize, remove the offset.
   983 | 						for (int j = 0; j < cont->nrverts; ++j)
   984 | 						{
   985 | 							int* v = &cont->rverts[j*4];
   986 | 							v[0] -= borderSize;
   987 | 							v[2] -= borderSize;
   988 | 						}
   989 | 					}
   990 | 					
   991 | 					cont->reg = reg;
   992 | 					cont->area = area;
   993 | 				}
   994 | 			}
   995 | 		}
   996 | 	}
   997 | 	
   998 | 	// Merge holes if needed.
   999 | 	if (cset.nconts > 0)
  1000 | 	{
  1001 | 		// Calculate winding of all polygons.
  1002 | 		rcScopedDelete<signed char> winding((signed char*)rcAlloc(sizeof(signed char)*cset.nconts, RC_ALLOC_TEMP));
  1003 | 		if (!winding)
  1004 | 		{
  1005 | 			ctx->log(RC_LOG_ERROR, "rcBuildContours: Out of memory 'hole' (%d).", cset.nconts);
  1006 | 			return false;
  1007 | 		}
  1008 | 		int nholes = 0;
  1009 | 		for (int i = 0; i < cset.nconts; ++i)
  1010 | 		{
  1011 | 			rcContour& cont = cset.conts[i];
  1012 | 			// If the contour is wound backwards, it is a hole.
  1013 | 			winding[i] = calcAreaOfPolygon2D(cont.verts, cont.nverts) < 0 ? -1 : 1;
  1014 | 			if (winding[i] < 0)
  1015 | 				nholes++;
  1016 | 		}
  1017 | 		
  1018 | 		if (nholes > 0)
  1019 | 		{
  1020 | 			// Collect outline contour and holes contours per region.
  1021 | 			// We assume that there is one outline and multiple holes.
  1022 | 			const int nregions = chf.maxRegions+1;
  1023 | 			rcScopedDelete<rcContourRegion> regions((rcContourRegion*)rcAlloc(sizeof(rcContourRegion)*nregions, RC_ALLOC_TEMP));
  1024 | 			if (!regions)
  1025 | 			{
  1026 | 				ctx->log(RC_LOG_ERROR, "rcBuildContours: Out of memory 'regions' (%d).", nregions);
  1027 | 				return false;
  1028 | 			}
  1029 | 			memset(regions, 0, sizeof(rcContourRegion)*nregions);
  1030 | 			
  1031 | 			rcScopedDelete<rcContourHole> holes((rcContourHole*)rcAlloc(sizeof(rcContourHole)*cset.nconts, RC_ALLOC_TEMP));
  1032 | 			if (!holes)
  1033 | 			{
  1034 | 				ctx->log(RC_LOG_ERROR, "rcBuildContours: Out of memory 'holes' (%d).", cset.nconts);
  1035 | 				return false;
  1036 | 			}
  1037 | 			memset(holes, 0, sizeof(rcContourHole)*cset.nconts);
  1038 | 			
  1039 | 			for (int i = 0; i < cset.nconts; ++i)
  1040 | 			{
  1041 | 				rcContour& cont = cset.conts[i];
  1042 | 				// Positively would contours are outlines, negative holes.
  1043 | 				if (winding[i] > 0)
  1044 | 				{
  1045 | 					if (regions[cont.reg].outline)
  1046 | 						ctx->log(RC_LOG_ERROR, "rcBuildContours: Multiple outlines for region %d.", cont.reg);
  1047 | 					regions[cont.reg].outline = &cont;
  1048 | 				}
  1049 | 				else
  1050 | 				{
  1051 | 					regions[cont.reg].nholes++;
  1052 | 				}
  1053 | 			}
  1054 | 			int index = 0;
  1055 | 			for (int i = 0; i < nregions; i++)
  1056 | 			{
  1057 | 				if (regions[i].nholes > 0)
  1058 | 				{
  1059 | 					regions[i].holes = &holes[index];
  1060 | 					index += regions[i].nholes;
  1061 | 					regions[i].nholes = 0;
  1062 | 				}
  1063 | 			}
  1064 | 			for (int i = 0; i < cset.nconts; ++i)
  1065 | 			{
  1066 | 				rcContour& cont = cset.conts[i];
  1067 | 				rcContourRegion& reg = regions[cont.reg];
  1068 | 				if (winding[i] < 0)
  1069 | 					reg.holes[reg.nholes++].contour = &cont;
  1070 | 			}
  1071 | 			
  1072 | 			// Finally merge each regions holes into the outline.
  1073 | 			for (int i = 0; i < nregions; i++)
  1074 | 			{
  1075 | 				rcContourRegion& reg = regions[i];
  1076 | 				if (!reg.nholes) continue;
  1077 | 				
  1078 | 				if (reg.outline)
  1079 | 				{
  1080 | 					mergeRegionHoles(ctx, reg);
  1081 | 				}
  1082 | 				else
  1083 | 				{
  1084 | 					// The region does not have an outline.
  1085 | 					// This can happen if the contour becaomes selfoverlapping because of
  1086 | 					// too aggressive simplification settings.
  1087 | 					ctx->log(RC_LOG_ERROR, "rcBuildContours: Bad outline for region %d, contour simplification is likely too aggressive.", i);
  1088 | 				}
  1089 | 			}
  1090 | 		}
  1091 | 		
  1092 | 	}
  1093 | 	
  1094 | 	return true;
  1095 | }
```

### Referenced Macro / Sibling Context
- Declaration `rcVcopy` (`Recast/Include/Recast.h:772`):
```cpp
inline void rcVcopy(float* dest, const float* v)
{
	dest[0] = v[0];
	dest[1] = v[1];
	dest[2] = v[2];
}

/// Returns the distance between two points.
```
- Declaration `rcMax` (`Recast/Include/Recast.h:664`):
```cpp
template<class T> inline T rcMax(T a, T b) { return a > b ? a : b; }

/// Returns the absolute value.
/// @param[in]		a	The value.
/// @return The absolute value of the specified value.
template<class T> inline T rcAbs(T a) { return a < 0 ? -a : a; }

/// Returns the square of the value.
```
- Declaration `rcAlloc` (`Recast/Include/RecastAlloc.h:58`):
```cpp
void* rcAlloc(size_t size, rcAllocHint hint);

/// Deallocates a memory block.  If @p ptr is NULL, this does nothing.
/// @warning This function leaves the value of @p ptr unchanged.  So it still
/// points to the same (now invalid) location, and not to null.
/// @param[in]    ptr  A pointer to a memory block previously allocated using #rcAlloc.
/// @see rcAlloc, rcAllocSetCustom
void rcFree(void* ptr);
```

---
## HLD-051 — `DetourCrowd/Source/DetourPathQueue.cpp:194` (`CPP`)
- **Enclosing Function**: `dtPathQueue::getPathResult` | **Card SHA-256**: `988a779862eff3f77639f2d3679b665c27f0595558ff59f6cf4889d581a7c566`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DetourCrowd/Include -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DetourCrowd.dir/Source/DetourPathQueue.cpp.o -c <repo>/DetourCrowd/Source/DetourPathQueue.cpp`
- **Top File Includes**: `#include <string.h>`, `#include "DetourPathQueue.h"`, `#include "DetourNavMesh.h"`, `#include "DetourNavMeshQuery.h"`, `#include "DetourAlloc.h"`, `#include "DetourCommon.h"`

### Source Context (lines 181-200; `>` marks flagged lines 194-194)
```cpp
   181 | dtStatus dtPathQueue::getPathResult(dtPathQueueRef ref, dtPolyRef* path, int* pathSize, const int maxPath)
   182 | {
   183 | 	for (int i = 0; i < MAX_QUEUE; ++i)
   184 | 	{
   185 | 		if (m_queue[i].ref == ref)
   186 | 		{
   187 | 			PathQuery& q = m_queue[i];
   188 | 			dtStatus details = q.status & DT_STATUS_DETAIL_MASK;
   189 | 			// Free request for reuse.
   190 | 			q.ref = DT_PATHQ_INVALID;
   191 | 			q.status = 0;
   192 | 			// Copy path
   193 | 			int n = dtMin(q.npath, maxPath);
>  194 | 			memcpy(path, q.path, sizeof(dtPolyRef)*n);
   195 | 			*pathSize = n;
   196 | 			return details | DT_SUCCESS;
   197 | 		}
   198 | 	}
   199 | 	return DT_FAILURE;
   200 | }
```

### Referenced Macro / Sibling Context
- Declaration `dtMin` (`Detour/Include/DetourCommon.h:51`):
```cpp
template<class T> inline T dtMin(T a, T b) { return a < b ? a : b; }

/// Returns the maximum of two values.
///  @param[in]		a	Value A
///  @param[in]		b	Value B
///  @return The maximum of the two values.
template<class T> inline T dtMax(T a, T b) { return a > b ? a : b; }

```

---
## HLD-052 — `DetourCrowd/Source/DetourPathCorridor.cpp:518` (`CPP`)
- **Enclosing Function**: `dtPathCorridor::setCorridor` | **Card SHA-256**: `5d8dd62086bafbf105d329721ec815ab3d446c75304225f6e139d49de58ed404`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DetourCrowd/Include -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DetourCrowd.dir/Source/DetourPathCorridor.cpp.o -c <repo>/DetourCrowd/Source/DetourPathCorridor.cpp`
- **Top File Includes**: `#include <string.h>`, `#include "DetourPathCorridor.h"`, `#include "DetourNavMeshQuery.h"`, `#include "DetourCommon.h"`, `#include "DetourAssert.h"`, `#include "DetourAlloc.h"`

### Source Context (lines 503-533; `>` marks flagged lines 518-518)
```cpp
   503 | }
   504 | 
   505 | /// @par
   506 | ///
   507 | /// The current corridor position is expected to be within the first polygon in the path. The target 
   508 | /// is expected to be in the last polygon. 
   509 | /// 
   510 | /// @warning The size of the path must not exceed the size of corridor's path buffer set during #init().
   511 | void dtPathCorridor::setCorridor(const float* target, const dtPolyRef* path, const int npath)
   512 | {
   513 | 	dtAssert(m_path);
   514 | 	dtAssert(npath > 0);
   515 | 	dtAssert(npath <= m_maxPath);
   516 | 	
   517 | 	dtVcopy(m_target, target);
>  518 | 	memcpy(m_path, path, sizeof(dtPolyRef)*npath);
   519 | 	m_npath = npath;
   520 | }
   521 | 
   522 | bool dtPathCorridor::fixPathStart(dtPolyRef safeRef, const float* safePos)
   523 | {
   524 | 	dtAssert(m_path);
   525 | 
   526 | 	dtVcopy(m_pos, safePos);
   527 | 	if (m_npath < 3 && m_npath > 0)
   528 | 	{
   529 | 		m_path[2] = m_path[m_npath-1];
   530 | 		m_path[0] = safeRef;
   531 | 		m_path[1] = 0;
   532 | 		m_npath = 3;
   533 | 	}
```

### Referenced Macro / Sibling Context
- Declaration `init` (`DetourCrowd/Source/DetourPathCorridor.cpp:215`):
```cpp
bool dtPathCorridor::init(const int maxPath)
{
	dtAssert(!m_path);
	m_path = (dtPolyRef*)dtAlloc(sizeof(dtPolyRef)*maxPath, DT_ALLOC_PERM);
	if (!m_path)
		return false;
	m_npath = 0;
	m_maxPath = maxPath;
```
- Declaration `dtVcopy` (`Detour/Include/DetourCommon.h:190`):
```cpp
inline void dtVcopy(float* dest, const float* a)
{
	dest[0] = a[0];
	dest[1] = a[1];
	dest[2] = a[2];
}

/// Derives the scalar length of the vector.
```

---
## HLD-053 — `DetourCrowd/Source/DetourCrowd.cpp:851` (`CPP`)
- **Enclosing Function**: `dtCrowd::updateMoveRequest` | **Card SHA-256**: `e74446b34d8561692d0fd8c0239b27b2686dfd3b9482b35b1fb483545248161c`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-125-memmove-unbounded` | `CWE-125` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-125 / CWE-787: memmove() length not bounded by buffer size --- potential OOB read or write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DetourCrowd/Include -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DetourCrowd.dir/Source/DetourCrowd.cpp.o -c <repo>/DetourCrowd/Source/DetourCrowd.cpp`
- **Top File Includes**: `#include <string.h>`, `#include <float.h>`, `#include <stdlib.h>`, `#include <new>`, `#include "DetourCrowd.h"`, `#include "DetourNavMesh.h"`

### Source Context (lines 677-904; `>` marks flagged lines 851-851)
```cpp
   677 | void dtCrowd::updateMoveRequest(const float /*dt*/)
   678 | {
   679 | 	const int PATH_MAX_AGENTS = 8;
   680 | 	dtCrowdAgent* queue[PATH_MAX_AGENTS];
   681 | 	int nqueue = 0;
   682 | 	
   683 | 	// Fire off new requests.
   684 | 	for (int i = 0; i < m_maxAgents; ++i)
   685 | 	{
   686 | 		dtCrowdAgent* ag = &m_agents[i];
   687 | 		if (!ag->active)
   688 | 			continue;
   689 | 		if (ag->state == DT_CROWDAGENT_STATE_INVALID)
   690 | 			continue;
   691 | 		if (ag->targetState == DT_CROWDAGENT_TARGET_NONE || ag->targetState == DT_CROWDAGENT_TARGET_VELOCITY)
   692 | 			continue;
   693 | 
   694 | 		if (ag->targetState == DT_CROWDAGENT_TARGET_REQUESTING)
   695 | 		{
   696 | 			const dtPolyRef* path = ag->corridor.getPath();
   697 | 			const int npath = ag->corridor.getPathCount();
   698 | 			dtAssert(npath);
   699 | 
   700 | 			static const int MAX_RES = 32;
   701 | 			float reqPos[3];
   702 | 			dtPolyRef reqPath[MAX_RES];	// The path to the request location
   703 | 			int reqPathCount = 0;
   704 | 
   705 | 			// Quick search towards the goal.
   706 | 			static const int MAX_ITER = 20;
   707 | 			m_navquery->initSlicedFindPath(path[0], ag->targetRef, ag->npos, ag->targetPos, &m_filters[ag->params.queryFilterType]);
   708 | 			m_navquery->updateSlicedFindPath(MAX_ITER, 0);
   709 | 			dtStatus status = 0;
   710 | 			if (ag->targetReplan) // && npath > 10)
   711 | 			{
   712 | 				// Try to use existing steady path during replan if possible.
   713 | 				status = m_navquery->finalizeSlicedFindPathPartial(path, npath, reqPath, &reqPathCount, MAX_RES);
   714 | 			}
   715 | 			else
   716 | 			{
   717 | 				// Try to move towards target when goal changes.
   718 | 				status = m_navquery->finalizeSlicedFindPath(reqPath, &reqPathCount, MAX_RES);
   719 | 			}
   720 | 
   721 | 			if (!dtStatusFailed(status) && reqPathCount > 0)
   722 | 			{
   723 | 				// In progress or succeed.
   724 | 				if (reqPath[reqPathCount-1] != ag->targetRef)
   725 | 				{
   726 | 					// Partial path, constrain target position inside the last polygon.
   727 | 					status = m_navquery->closestPointOnPoly(reqPath[reqPathCount-1], ag->targetPos, reqPos, 0);
   728 | 					if (dtStatusFailed(status))
   729 | 						reqPathCount = 0;
   730 | 				}
   731 | 				else
   732 | 				{
   733 | 					dtVcopy(reqPos, ag->targetPos);
   734 | 				}
   735 | 			}
   736 | 			else
   737 | 			{
   738 | 				reqPathCount = 0;
   739 | 			}
   740 | 				
   741 | 			if (!reqPathCount)
   742 | 			{
   743 | 				// Could not find path, start the request from current location.
   744 | 				dtVcopy(reqPos, ag->npos);
   745 | 				reqPath[0] = path[0];
   746 | 				reqPathCount = 1;
   747 | 			}
   748 | 
   749 | 			ag->corridor.setCorridor(reqPos, reqPath, reqPathCount);
   750 | 			ag->boundary.reset();
   751 | 			ag->partial = false;
   752 | 
   753 | 			if (reqPath[reqPathCount-1] == ag->targetRef)
   754 | 			{
   755 | 				ag->targetState = DT_CROWDAGENT_TARGET_VALID;
   756 | 				ag->targetReplanTime = 0.0;
   757 | 			}
   758 | 			else
   759 | 			{
   760 | 				// The path is longer or potentially unreachable, full plan.
   761 | 				ag->targetState = DT_CROWDAGENT_TARGET_WAITING_FOR_QUEUE;
   762 | 			}
   763 | 		}
   764 | 		
   765 | 		if (ag->targetState == DT_CROWDAGENT_TARGET_WAITING_FOR_QUEUE)
   766 | 		{
   767 | 			nqueue = addToPathQueue(ag, queue, nqueue, PATH_MAX_AGENTS);
   768 | 		}
   769 | 	}
   770 | 
   771 | 	for (int i = 0; i < nqueue; ++i)
   772 | 	{
   773 | 		dtCrowdAgent* ag = queue[i];
   774 | 		ag->targetPathqRef = m_pathq.request(ag->corridor.getLastPoly(), ag->targetRef,
   775 | 											 ag->corridor.getTarget(), ag->targetPos, &m_filters[ag->params.queryFilterType]);
   776 | 		if (ag->targetPathqRef != DT_PATHQ_INVALID)
   777 | 			ag->targetState = DT_CROWDAGENT_TARGET_WAITING_FOR_PATH;
   778 | 	}
   779 | 
   780 | 	
   781 | 	// Update requests.
   782 | 	m_pathq.update(MAX_ITERS_PER_UPDATE);
   783 | 
   784 | 	dtStatus status;
   785 | 
   786 | 	// Process path results.
   787 | 	for (int i = 0; i < m_maxAgents; ++i)
   788 | 	{
   789 | 		dtCrowdAgent* ag = &m_agents[i];
   790 | 		if (!ag->active)
   791 | 			continue;
   792 | 		if (ag->targetState == DT_CROWDAGENT_TARGET_NONE || ag->targetState == DT_CROWDAGENT_TARGET_VELOCITY)
   793 | 			continue;
   794 | 		
   795 | 		if (ag->targetState == DT_CROWDAGENT_TARGET_WAITING_FOR_PATH)
   796 | 		{
   797 | 			// Poll path queue.
   798 | 			status = m_pathq.getRequestStatus(ag->targetPathqRef);
   799 | 			if (dtStatusFailed(status))
   800 | 			{
   801 | 				// Path find failed, retry if the target location is still valid.
   802 | 				ag->targetPathqRef = DT_PATHQ_INVALID;
   803 | 				if (ag->targetRef)
   804 | 					ag->targetState = DT_CROWDAGENT_TARGET_REQUESTING;
   805 | 				else
   806 | 					ag->targetState = DT_CROWDAGENT_TARGET_FAILED;
   807 | 				ag->targetReplanTime = 0.0;
   808 | 			}
   809 | 			else if (dtStatusSucceed(status))
   810 | 			{
   811 | 				const dtPolyRef* path = ag->corridor.getPath();
   812 | 				const int npath = ag->corridor.getPathCount();
   813 | 				dtAssert(npath);
   814 | 				
   815 | 				// Apply results.
   816 | 				float targetPos[3];
   817 | 				dtVcopy(targetPos, ag->targetPos);
   818 | 				
   819 | 				dtPolyRef* res = m_pathResult;
   820 | 				bool valid = true;
   821 | 				int nres = 0;
   822 | 				status = m_pathq.getPathResult(ag->targetPathqRef, res, &nres, m_maxPathResult);
   823 | 				if (dtStatusFailed(status) || !nres)
   824 | 					valid = false;
   825 | 
   826 | 				if (dtStatusDetail(status, DT_PARTIAL_RESULT))
   827 | 					ag->partial = true;
   828 | 				else
   829 | 					ag->partial = false;
   830 | 
   831 | 				// Merge result and existing path.
   832 | 				// The agent might have moved whilst the request is
   833 | 				// being processed, so the path may have changed.
   834 | 				// We assume that the end of the path is at the same location
   835 | 				// where the request was issued.
   836 | 				
   837 | 				// The last ref in the old path should be the same as
   838 | 				// the location where the request was issued..
   839 | 				if (valid && path[npath-1] != res[0])
   840 | 					valid = false;
   841 | 				
   842 | 				if (valid)
   843 | 				{
   844 | 					// Put the old path infront of the old path.
   845 | 					if (npath > 1)
   846 | 					{
   847 | 						// Make space for the old path.
   848 | 						if ((npath-1)+nres > m_maxPathResult)
   849 | 							nres = m_maxPathResult - (npath-1);
   850 | 						
>  851 | 						memmove(res+npath-1, res, sizeof(dtPolyRef)*nres);
   852 | 						// Copy old path in the beginning.
   853 | 						memcpy(res, path, sizeof(dtPolyRef)*(npath-1));
   854 | 						nres += npath-1;
   855 | 						
   856 | 						// Remove trackbacks
   857 | 						for (int j = 0; j < nres; ++j)
   858 | 						{
   859 | 							if (j-1 >= 0 && j+1 < nres)
   860 | 							{
   861 | 								if (res[j-1] == res[j+1])
   862 | 								{
   863 | 									memmove(res+(j-1), res+(j+1), sizeof(dtPolyRef)*(nres-(j+1)));
   864 | 									nres -= 2;
   865 | 									j -= 2;
   866 | 								}
   867 | 							}
   868 | 						}
   869 | 						
   870 | 					}
   871 | 					
   872 | 					// Check for partial path.
   873 | 					if (res[nres-1] != ag->targetRef)
   874 | 					{
   875 | 						// Partial path, constrain target position inside the last polygon.
   876 | 						float nearest[3];
   877 | 						status = m_navquery->closestPointOnPoly(res[nres-1], targetPos, nearest, 0);
   878 | 						if (dtStatusSucceed(status))
   879 | 							dtVcopy(targetPos, nearest);
   880 | 						else
   881 | 							valid = false;
   882 | 					}
   883 | 				}
   884 | 				
   885 | 				if (valid)
   886 | 				{
   887 | 					// Set current corridor.
   888 | 					ag->corridor.setCorridor(targetPos, res, nres);
   889 | 					// Force to update boundary.
   890 | 					ag->boundary.reset();
   891 | 					ag->targetState = DT_CROWDAGENT_TARGET_VALID;
   892 | 				}
   893 | 				else
   894 | 				{
   895 | 					// Something went wrong.
   896 | 					ag->targetState = DT_CROWDAGENT_TARGET_FAILED;
   897 | 				}
   898 | 
   899 | 				ag->targetReplanTime = 0.0;
   900 | 			}
   901 | 		}
   902 | 	}
   903 | 	
   904 | }
```

### Referenced Macro / Sibling Context
- Declaration `initSlicedFindPath` (`Detour/Source/DetourNavMeshQuery.cpp:1216`):
```cpp
dtStatus dtNavMeshQuery::initSlicedFindPath(dtPolyRef startRef, dtPolyRef endRef,
											const float* startPos, const float* endPos,
											const dtQueryFilter* filter, const unsigned int options)
{
	dtAssert(m_nav);
	dtAssert(m_nodePool);
	dtAssert(m_openList);

```
- Declaration `updateSlicedFindPath` (`Detour/Source/DetourNavMeshQuery.cpp:1280`):
```cpp
dtStatus dtNavMeshQuery::updateSlicedFindPath(const int maxIter, int* doneIters)
{
	if (!dtStatusInProgress(m_query.status))
		return m_query.status;

	// Make sure the request is still valid.
	if (!m_nav->isValidPolyRef(m_query.startRef) || !m_nav->isValidPolyRef(m_query.endRef))
	{
```

---
## HLD-054 — `Detour/Source/DetourNavMeshBuilder.cpp:447` (`CPP`)
- **Enclosing Function**: `dtCreateNavMeshData` | **Card SHA-256**: `4d764b7d6768286a137ea52bb19787679eb2811dd2183eba4066649fa86b5805`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/Detour.dir/Source/DetourNavMeshBuilder.cpp.o -c <repo>/Detour/Source/DetourNavMeshBuilder.cpp`
- **Top File Includes**: `#include <stdio.h>`, `#include <stdlib.h>`, `#include <string.h>`, `#include <float.h>`, `#include "DetourNavMesh.h"`, `#include "DetourCommon.h"`

### Source Context (lines 280-658; `>` marks flagged lines 447-447)
```cpp
   280 | bool dtCreateNavMeshData(dtNavMeshCreateParams* params, unsigned char** outData, int* outDataSize)
   281 | {
   282 | 	if (params->nvp > DT_VERTS_PER_POLYGON)
   283 | 		return false;
   284 | 	if (params->vertCount >= 0xffff)
   285 | 		return false;
   286 | 	if (!params->vertCount || !params->verts)
   287 | 		return false;
   288 | 	if (!params->polyCount || !params->polys)
   289 | 		return false;
   290 | 
   291 | 	const int nvp = params->nvp;
   292 | 	
   293 | 	// Classify off-mesh connection points. We store only the connections
   294 | 	// whose start point is inside the tile.
   295 | 	unsigned char* offMeshConClass = 0;
   296 | 	int storedOffMeshConCount = 0;
   297 | 	int offMeshConLinkCount = 0;
   298 | 	
   299 | 	if (params->offMeshConCount > 0)
   300 | 	{
   301 | 		offMeshConClass = (unsigned char*)dtAlloc(sizeof(unsigned char)*params->offMeshConCount*2, DT_ALLOC_TEMP);
   302 | 		if (!offMeshConClass)
   303 | 			return false;
   304 | 
   305 | 		// Find tight heigh bounds, used for culling out off-mesh start locations.
   306 | 		float hmin = FLT_MAX;
   307 | 		float hmax = -FLT_MAX;
   308 | 		
   309 | 		if (params->detailVerts && params->detailVertsCount)
   310 | 		{
   311 | 			for (int i = 0; i < params->detailVertsCount; ++i)
   312 | 			{
   313 | 				const float h = params->detailVerts[i*3+1];
   314 | 				hmin = dtMin(hmin,h);
   315 | 				hmax = dtMax(hmax,h);
   316 | 			}
   317 | 		}
   318 | 		else
   319 | 		{
   320 | 			for (int i = 0; i < params->vertCount; ++i)
   321 | 			{
   322 | 				const unsigned short* iv = &params->verts[i*3];
   323 | 				const float h = params->bmin[1] + iv[1] * params->ch;
   324 | 				hmin = dtMin(hmin,h);
   325 | 				hmax = dtMax(hmax,h);
   326 | 			}
   327 | 		}
   328 | 		hmin -= params->walkableClimb;
   329 | 		hmax += params->walkableClimb;
   330 | 		float bmin[3], bmax[3];
   331 | 		dtVcopy(bmin, params->bmin);
   332 | 		dtVcopy(bmax, params->bmax);
   333 | 		bmin[1] = hmin;
   334 | 		bmax[1] = hmax;
   335 | 
   336 | 		for (int i = 0; i < params->offMeshConCount; ++i)
   337 | 		{
   338 | 			const float* p0 = &params->offMeshConVerts[(i*2+0)*3];
   339 | 			const float* p1 = &params->offMeshConVerts[(i*2+1)*3];
   340 | 			offMeshConClass[i*2+0] = classifyOffMeshPoint(p0, bmin, bmax);
   341 | 			offMeshConClass[i*2+1] = classifyOffMeshPoint(p1, bmin, bmax);
   342 | 
   343 | 			// Zero out off-mesh start positions which are not even potentially touching the mesh.
   344 | 			if (offMeshConClass[i*2+0] == 0xff)
   345 | 			{
   346 | 				if (p0[1] < bmin[1] || p0[1] > bmax[1])
   347 | 					offMeshConClass[i*2+0] = 0;
   348 | 			}
   349 | 
   350 | 			// Cound how many links should be allocated for off-mesh connections.
   351 | 			if (offMeshConClass[i*2+0] == 0xff)
   352 | 				offMeshConLinkCount++;
   353 | 			if (offMeshConClass[i*2+1] == 0xff)
   354 | 				offMeshConLinkCount++;
   355 | 
   356 | 			if (offMeshConClass[i*2+0] == 0xff)
   357 | 				storedOffMeshConCount++;
   358 | 		}
   359 | 	}
   360 | 	
   361 | 	// Off-mesh connections are stored as polygons, adjust values.
   362 | 	const int totPolyCount = params->polyCount + storedOffMeshConCount;
   363 | 	const int totVertCount = params->vertCount + storedOffMeshConCount*2;
   364 | 	
   365 | 	// Find portal edges which are at tile borders.
   366 | 	int edgeCount = 0;
   367 | 	int portalCount = 0;
   368 | 	for (int i = 0; i < params->polyCount; ++i)
   369 | 	{
   370 | 		const unsigned short* p = &params->polys[i*2*nvp];
   371 | 		for (int j = 0; j < nvp; ++j)
   372 | 		{
   373 | 			if (p[j] == MESH_NULL_IDX) break;
   374 | 			edgeCount++;
   375 | 			
   376 | 			if (p[nvp+j] & 0x8000)
   377 | 			{
   378 | 				unsigned short dir = p[nvp+j] & 0xf;
   379 | 				if (dir != 0xf)
   380 | 					portalCount++;
   381 | 			}
   382 | 		}
   383 | 	}
   384 | 
   385 | 	const int maxLinkCount = edgeCount + portalCount*2 + offMeshConLinkCount*2;
   386 | 	
   387 | 	// Find unique detail vertices.
   388 | 	int uniqueDetailVertCount = 0;
   389 | 	int detailTriCount = 0;
   390 | 	if (params->detailMeshes)
   391 | 	{
   392 | 		// Has detail mesh, count unique detail vertex count and use input detail tri count.
   393 | 		detailTriCount = params->detailTriCount;
   394 | 		for (int i = 0; i < params->polyCount; ++i)
   395 | 		{
   396 | 			const unsigned short* p = &params->polys[i*nvp*2];
   397 | 			int ndv = params->detailMeshes[i*4+1];
   398 | 			int nv = 0;
   399 | 			for (int j = 0; j < nvp; ++j)
   400 | 			{
   401 | 				if (p[j] == MESH_NULL_IDX) break;
   402 | 				nv++;
   403 | 			}
   404 | 			ndv -= nv;
   405 | 			uniqueDetailVertCount += ndv;
   406 | 		}
   407 | 	}
   408 | 	else
   409 | 	{
   410 | 		// No input detail mesh, build detail mesh from nav polys.
   411 | 		uniqueDetailVertCount = 0; // No extra detail verts.
   412 | 		detailTriCount = 0;
   413 | 		for (int i = 0; i < params->polyCount; ++i)
   414 | 		{
   415 | 			const unsigned short* p = &params->polys[i*nvp*2];
   416 | 			int nv = 0;
   417 | 			for (int j = 0; j < nvp; ++j)
   418 | 			{
   419 | 				if (p[j] == MESH_NULL_IDX) break;
   420 | 				nv++;
   421 | 			}
   422 | 			detailTriCount += nv-2;
   423 | 		}
   424 | 	}
   425 | 	
   426 | 	// Calculate data size
   427 | 	const int headerSize = dtAlign4(sizeof(dtMeshHeader));
   428 | 	const int vertsSize = dtAlign4(sizeof(float)*3*totVertCount);
   429 | 	const int polysSize = dtAlign4(sizeof(dtPoly)*totPolyCount);
   430 | 	const int linksSize = dtAlign4(sizeof(dtLink)*maxLinkCount);
   431 | 	const int detailMeshesSize = dtAlign4(sizeof(dtPolyDetail)*params->polyCount);
   432 | 	const int detailVertsSize = dtAlign4(sizeof(float)*3*uniqueDetailVertCount);
   433 | 	const int detailTrisSize = dtAlign4(sizeof(unsigned char)*4*detailTriCount);
   434 | 	const int bvTreeSize = params->buildBvTree ? dtAlign4(sizeof(dtBVNode)*params->polyCount*2) : 0;
   435 | 	const int offMeshConsSize = dtAlign4(sizeof(dtOffMeshConnection)*storedOffMeshConCount);
   436 | 	
   437 | 	const int dataSize = headerSize + vertsSize + polysSize + linksSize +
   438 | 						 detailMeshesSize + detailVertsSize + detailTrisSize +
   439 | 						 bvTreeSize + offMeshConsSize;
   440 | 						 
   441 | 	unsigned char* data = (unsigned char*)dtAlloc(sizeof(unsigned char)*dataSize, DT_ALLOC_PERM);
   442 | 	if (!data)
   443 | 	{
   444 | 		dtFree(offMeshConClass);
   445 | 		return false;
   446 | 	}
>  447 | 	memset(data, 0, dataSize);
   448 | 	
   449 | 	unsigned char* d = data;
   450 | 
   451 | 	dtMeshHeader* header = dtGetThenAdvanceBufferPointer<dtMeshHeader>(d, headerSize);
   452 | 	float* navVerts = dtGetThenAdvanceBufferPointer<float>(d, vertsSize);
   453 | 	dtPoly* navPolys = dtGetThenAdvanceBufferPointer<dtPoly>(d, polysSize);
   454 | 	d += linksSize; // Ignore links; just leave enough space for them. They'll be created on load.
   455 | 	dtPolyDetail* navDMeshes = dtGetThenAdvanceBufferPointer<dtPolyDetail>(d, detailMeshesSize);
   456 | 	float* navDVerts = dtGetThenAdvanceBufferPointer<float>(d, detailVertsSize);
   457 | 	unsigned char* navDTris = dtGetThenAdvanceBufferPointer<unsigned char>(d, detailTrisSize);
   458 | 	dtBVNode* navBvtree = dtGetThenAdvanceBufferPointer<dtBVNode>(d, bvTreeSize);
   459 | 	dtOffMeshConnection* offMeshCons = dtGetThenAdvanceBufferPointer<dtOffMeshConnection>(d, offMeshConsSize);
   460 | 	
   461 | 	
   462 | 	// Store header
   463 | 	header->magic = DT_NAVMESH_MAGIC;
   464 | 	header->version = DT_NAVMESH_VERSION;
   465 | 	header->x = params->tileX;
   466 | 	header->y = params->tileY;
   467 | 	header->layer = params->tileLayer;
   468 | 	header->userId = params->userId;
   469 | 	header->polyCount = totPolyCount;
   470 | 	header->vertCount = totVertCount;
   471 | 	header->maxLinkCount = maxLinkCount;
   472 | 	dtVcopy(header->bmin, params->bmin);
   473 | 	dtVcopy(header->bmax, params->bmax);
   474 | 	header->detailMeshCount = params->polyCount;
   475 | 	header->detailVertCount = uniqueDetailVertCount;
   476 | 	header->detailTriCount = detailTriCount;
   477 | 	header->bvQuantFactor = 1.0f / params->cs;
   478 | 	header->offMeshBase = params->polyCount;
   479 | 	header->walkableHeight = params->walkableHeight;
   480 | 	header->walkableRadius = params->walkableRadius;
   481 | 	header->walkableClimb = params->walkableClimb;
   482 | 	header->offMeshConCount = storedOffMeshConCount;
   483 | 	header->bvNodeCount = params->buildBvTree ? params->polyCount*2 : 0;
   484 | 	
   485 | 	const int offMeshVertsBase = params->vertCount;
   486 | 	const int offMeshPolyBase = params->polyCount;
   487 | 	
   488 | 	// Store vertices
   489 | 	// Mesh vertices
   490 | 	for (int i = 0; i < params->vertCount; ++i)
   491 | 	{
   492 | 		const unsigned short* iv = &params->verts[i*3];
   493 | 		float* v = &navVerts[i*3];
   494 | 		v[0] = params->bmin[0] + iv[0] * params->cs;
   495 | 		v[1] = params->bmin[1] + iv[1] * params->ch;
   496 | 		v[2] = params->bmin[2] + iv[2] * params->cs;
   497 | 	}
   498 | 	// Off-mesh link vertices.
   499 | 	int n = 0;
   500 | 	for (int i = 0; i < params->offMeshConCount; ++i)
   501 | 	{
   502 | 		// Only store connections which start from this tile.
   503 | 		if (offMeshConClass[i*2+0] == 0xff)
   504 | 		{
   505 | 			const float* linkv = &params->offMeshConVerts[i*2*3];
   506 | 			float* v = &navVerts[(offMeshVertsBase + n*2)*3];
   507 | 			dtVcopy(&v[0], &linkv[0]);
   508 | 			dtVcopy(&v[3], &linkv[3]);
   509 | 			n++;
   510 | 		}
   511 | 	}
   512 | 	
   513 | 	// Store polygons
   514 | 	// Mesh polys
   515 | 	const unsigned short* src = params->polys;
   516 | 	for (int i = 0; i < params->polyCount; ++i)
   517 | 	{
   518 | 		dtPoly* p = &navPolys[i];
   519 | 		p->vertCount = 0;
   520 | 		p->flags = params->polyFlags[i];
   521 | 		p->setArea(params->polyAreas[i]);
   522 | 		p->setType(DT_POLYTYPE_GROUND);
   523 | 		for (int j = 0; j < nvp; ++j)
   524 | 		{
   525 | 			if (src[j] == MESH_NULL_IDX) break;
   526 | 			p->verts[j] = src[j];
   527 | 			if (src[nvp+j] & 0x8000)
   528 | 			{
   529 | 				// Border or portal edge.
   530 | 				unsigned short dir = src[nvp+j] & 0xf;
   531 | 				if (dir == 0xf) // Border
   532 | 					p->neis[j] = 0;
   533 | 				else if (dir == 0) // Portal x-
   534 | 					p->neis[j] = DT_EXT_LINK | 4;
   535 | 				else if (dir == 1) // Portal z+
   536 | 					p->neis[j] = DT_EXT_LINK | 2;
   537 | 				else if (dir == 2) // Portal x+
   538 | 					p->neis[j] = DT_EXT_LINK | 0;
   539 | 				else if (dir == 3) // Portal z-
   540 | 					p->neis[j] = DT_EXT_LINK | 6;
   541 | 			}
   542 | 			else
   543 | 			{
   544 | 				// Normal connection
   545 | 				p->neis[j] = src[nvp+j]+1;
   546 | 			}
   547 | 			
   548 | 			p->vertCount++;
   549 | 		}
   550 | 		src += nvp*2;
   551 | 	}
   552 | 	// Off-mesh connection vertices.
   553 | 	n = 0;
   554 | 	for (int i = 0; i < params->offMeshConCount; ++i)
   555 | 	{
   556 | 		// Only store connections which start from this tile.
   557 | 		if (offMeshConClass[i*2+0] == 0xff)
   558 | 		{
   559 | 			dtPoly* p = &navPolys[offMeshPolyBase+n];
   560 | 			p->vertCount = 2;
   561 | 			p->verts[0] = (unsigned short)(offMeshVertsBase + n*2+0);
   562 | 			p->verts[1] = (unsigned short)(offMeshVertsBase + n*2+1);
   563 | 			p->flags = params->offMeshConFlags[i];
   564 | 			p->setArea(params->offMeshConAreas[i]);
   565 | 			p->setType(DT_POLYTYPE_OFFMESH_CONNECTION);
   566 | 			n++;
   567 | 		}
   568 | 	}
   569 | 
   570 | 	// Store detail meshes and vertices.
   571 | 	// The nav polygon vertices are stored as the first vertices on each mesh.
   572 | 	// We compress the mesh data by skipping them and using the navmesh coordinates.
   573 | 	if (params->detailMeshes)
   574 | 	{
   575 | 		unsigned short vbase = 0;
   576 | 		for (int i = 0; i < params->polyCount; ++i)
   577 | 		{
   578 | 			dtPolyDetail& dtl = navDMeshes[i];
   579 | 			const int vb = (int)params->detailMeshes[i*4+0];
   580 | 			const int ndv = (int)params->detailMeshes[i*4+1];
   581 | 			const int nv = navPolys[i].vertCount;
   582 | 			dtl.vertBase = (unsigned int)vbase;
   583 | 			dtl.vertCount = (unsigned char)(ndv-nv);
   584 | 			dtl.triBase = (unsigned int)params->detailMeshes[i*4+2];
   585 | 			dtl.triCount = (unsigned char)params->detailMeshes[i*4+3];
   586 | 			// Copy vertices except the first 'nv' verts which are equal to nav poly verts.
   587 | 			if (ndv-nv)
   588 | 			{
   589 | 				memcpy(&navDVerts[vbase*3], &params->detailVerts[(vb+nv)*3], sizeof(float)*3*(ndv-nv));
   590 | 				vbase += (unsigned short)(ndv-nv);
   591 | 			}
   592 | 		}
   593 | 		// Store triangles.
   594 | 		memcpy(navDTris, params->detailTris, sizeof(unsigned char)*4*params->detailTriCount);
   595 | 	}
   596 | 	else
   597 | 	{
   598 | 		// Create dummy detail mesh by triangulating polys.
   599 | 		int tbase = 0;
   600 | 		for (int i = 0; i < params->polyCount; ++i)
   601 | 		{
   602 | 			dtPolyDetail& dtl = navDMeshes[i];
   603 | 			const int nv = navPolys[i].vertCount;
   604 | 			dtl.vertBase = 0;
   605 | 			dtl.vertCount = 0;
   606 | 			dtl.triBase = (unsigned int)tbase;
   607 | 			dtl.triCount = (unsigned char)(nv-2);
   608 | 			// Triangulate polygon (local indices).
   609 | 			for (int j = 2; j < nv; ++j)
   610 | 			{
   611 | 				unsigned char* t = &navDTris[tbase*4];
   612 | 				t[0] = 0;
   613 | 				t[1] = (unsigned char)(j-1);
   614 | 				t[2] = (unsigned char)j;
   615 | 				// Bit for each edge that belongs to poly boundary.
   616 | 				t[3] = (1<<2);
   617 | 				if (j == 2) t[3] |= (1<<0);
   618 | 				if (j == nv-1) t[3] |= (1<<4);
   619 | 				tbase++;
   620 | 			}
   621 | 		}
   622 | 	}
   623 | 
   624 | 	// Store and create BVtree.
   625 | 	if (params->buildBvTree)
   626 | 	{
   627 | 		createBVTree(params, navBvtree, 2*params->polyCount);
   628 | 	}
   629 | 	
   630 | 	// Store Off-Mesh connections.
   631 | 	n = 0;
   632 | 	for (int i = 0; i < params->offMeshConCount; ++i)
   633 | 	{
   634 | 		// Only store connections which start from this tile.
   635 | 		if (offMeshConClass[i*2+0] == 0xff)
   636 | 		{
   637 | 			dtOffMeshConnection* con = &offMeshCons[n];
   638 | 			con->poly = (unsigned short)(offMeshPolyBase + n);
   639 | 			// Copy connection end-points.
   640 | 			const float* endPts = &params->offMeshConVerts[i*2*3];
   641 | 			dtVcopy(&con->pos[0], &endPts[0]);
   642 | 			dtVcopy(&con->pos[3], &endPts[3]);
   643 | 			con->rad = params->offMeshConRad[i];
   644 | 			con->flags = params->offMeshConDir[i] ? DT_OFFMESH_CON_BIDIR : 0;
   645 | 			con->side = offMeshConClass[i*2+1];
   646 | 			if (params->offMeshConUserID)
   647 | 				con->userId = params->offMeshConUserID[i];
   648 | 			n++;
   649 | 		}
   650 | 	}
   651 | 		
   652 | 	dtFree(offMeshConClass);
   653 | 	
   654 | 	*outData = data;
   655 | 	*outDataSize = dataSize;
   656 | 	
   657 | 	return true;
   658 | }
```

### Referenced Macro / Sibling Context
- Declaration `dtAlloc` (`Detour/Include/DetourAlloc.h:54`):
```cpp
void* dtAlloc(size_t size, dtAllocHint hint);

/// Deallocates a memory block.
///  @param[in]		ptr		A pointer to a memory block previously allocated using #dtAlloc.
/// @see dtAlloc
void dtFree(void* ptr);

#endif
```
- Declaration `dtMin` (`Detour/Include/DetourCommon.h:51`):
```cpp
template<class T> inline T dtMin(T a, T b) { return a < b ? a : b; }

/// Returns the maximum of two values.
///  @param[in]		a	Value A
///  @param[in]		b	Value B
///  @return The maximum of the two values.
template<class T> inline T dtMax(T a, T b) { return a > b ? a : b; }

```
- Declaration `dtMax` (`Detour/Include/DetourCommon.h:57`):
```cpp
template<class T> inline T dtMax(T a, T b) { return a > b ? a : b; }

/// Returns the absolute value.
///  @param[in]		a	The value.
///  @return The absolute value of the specified value.
template<class T> inline T dtAbs(T a) { return a < 0 ? -a : a; }

/// Returns the square of the value.
```
- Declaration `dtVcopy` (`Detour/Include/DetourCommon.h:190`):
```cpp
inline void dtVcopy(float* dest, const float* a)
{
	dest[0] = a[0];
	dest[1] = a[1];
	dest[2] = a[2];
}

/// Derives the scalar length of the vector.
```

---
## HLD-055 — `DetourCrowd/Source/DetourProximityGrid.cpp:168` (`CPP`)
- **Enclosing Function**: `dtProximityGrid::queryItems` | **Card SHA-256**: `343a34b7cc3e13e54922d6624311e7610395250fe3de2620b1e158931ccc2e35`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `/usr/bin/c++ -DRC_DISABLE_ASSERTS -I<repo>/DetourCrowd/Include -I<repo>/Detour/Include -std=c++98 -Wall -Wextra -Werror -Wno-error=maybe-uninitialized -fno-rtti -fno-exceptions -g -o CMakeFiles/DetourCrowd.dir/Source/DetourProximityGrid.cpp.o -c <repo>/DetourCrowd/Source/DetourProximityGrid.cpp`
- **Top File Includes**: `#include <string.h>`, `#include <new>`, `#include "DetourProximityGrid.h"`, `#include "DetourCommon.h"`, `#include "DetourMath.h"`, `#include "DetourAlloc.h"`

### Source Context (lines 136-177; `>` marks flagged lines 168-168)
```cpp
   136 | int dtProximityGrid::queryItems(const float minx, const float miny,
   137 | 								const float maxx, const float maxy,
   138 | 								unsigned short* ids, const int maxIds) const
   139 | {
   140 | 	const int iminx = (int)dtMathFloorf(minx * m_invCellSize);
   141 | 	const int iminy = (int)dtMathFloorf(miny * m_invCellSize);
   142 | 	const int imaxx = (int)dtMathFloorf(maxx * m_invCellSize);
   143 | 	const int imaxy = (int)dtMathFloorf(maxy * m_invCellSize);
   144 | 	
   145 | 	int n = 0;
   146 | 	
   147 | 	for (int y = iminy; y <= imaxy; ++y)
   148 | 	{
   149 | 		for (int x = iminx; x <= imaxx; ++x)
   150 | 		{
   151 | 			const int h = hashPos2(x, y, m_bucketsSize);
   152 | 			unsigned short idx = m_buckets[h];
   153 | 			while (idx != 0xffff)
   154 | 			{
   155 | 				Item& item = m_pool[idx];
   156 | 				if ((int)item.x == x && (int)item.y == y)
   157 | 				{
   158 | 					// Check if the id exists already.
   159 | 					const unsigned short* end = ids + n;
   160 | 					unsigned short* i = ids;
   161 | 					while (i != end && *i != item.id)
   162 | 						++i;
   163 | 					// Item not found, add it.
   164 | 					if (i == end)
   165 | 					{
   166 | 						if (n >= maxIds)
   167 | 							return n;
>  168 | 						ids[n++] = item.id;
   169 | 					}
   170 | 				}
   171 | 				idx = item.next;
   172 | 			}
   173 | 		}
   174 | 	}
   175 | 	
   176 | 	return n;
   177 | }
```

### Referenced Macro / Sibling Context
- Declaration `dtMathFloorf` (`Detour/Include/DetourMath.h:14`):
```cpp
inline float dtMathFloorf(float x) { return floorf(x); }
inline float dtMathCeilf(float x) { return ceilf(x); }
inline float dtMathCosf(float x) { return cosf(x); }
inline float dtMathSinf(float x) { return sinf(x); }
inline float dtMathAtan2f(float y, float x) { return atan2f(y, x); }
inline bool dtMathIsfinite(float x)
{
#ifndef RC_FAST_MATH
```
- Declaration `hashPos2` (`DetourCrowd/Source/DetourProximityGrid.cpp:43`):
```cpp
inline int hashPos2(int x, int y, int n)
{
	return ((x*73856093) ^ (y*19349663)) & (n-1);
}


dtProximityGrid::dtProximityGrid() :
	m_cellSize(0),
```

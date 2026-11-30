import { test } from "node:test";
import assert from "node:assert/strict";
import { treeRows, withDeleted } from "../tree.js";

const dir = (path) => ({ path, type: "dir" });
const file = (path) => ({ path, type: "file" });

test("each directory is followed by what it holds, directories first", () => {
  const rows = treeRows([dir("/"), dir("/a"), file("/a-b"), file("/a/z"), dir("/a/y"), file("/a/y/x"), file("/b")]);
  assert.deepEqual(rows.map((r) => [r.file.path, r.depth, r.name]), [
    ["/", 0, "/"],
    ["/a", 1, "a"],
    ["/a/y", 2, "y"],
    ["/a/y/x", 3, "x"],
    ["/a/z", 2, "z"],
    ["/a-b", 1, "a-b"],
    ["/b", 1, "b"],
  ]);
});

test("a listing of a subdirectory starts at its depth", () => {
  const rows = treeRows([dir("/in"), file("/in/b"), file("/in/a")]);
  assert.deepEqual(rows.map((r) => [r.file.path, r.depth]), [["/in", 0], ["/in/a", 1], ["/in/b", 1]]);
});

test("a deleted file appears under its directory, which is marked deleted if it is gone too", () => {
  const files = withDeleted([dir("/"), dir("/in"), file("/in/b")], [
    { path: "/in/a", size: 3 },
    { path: "/out/old/c", size: 4 },
    { path: "/out/old/d", size: 5 },
  ]);
  assert.deepEqual(treeRows(files).map((r) => [r.file.path, r.file.seed]), [
    ["/", undefined],
    ["/in", undefined],
    ["/in/a", "deleted"],
    ["/in/b", undefined],
    ["/out", "deleted"],
    ["/out/old", "deleted"],
    ["/out/old/c", "deleted"],
    ["/out/old/d", "deleted"],
  ]);
  assert.equal(files.find((f) => f.path === "/in/a").size, 3);
});

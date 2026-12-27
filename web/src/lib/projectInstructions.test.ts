import { beforeEach, expect, it, vi } from "vitest";
import { listProjectsForEditor } from "./api";
import { request } from "./http";

vi.mock("./http", () => ({ request: vi.fn() }));
const send = vi.mocked(request);

beforeEach(() => {
  send.mockReset();
});

it("uses a fresh snapshot when the editor is ready, preserving empty text", async () => {
  const projects = [{ id: "two", instructions: "old" }, { id: "one" }];
  send.mockResolvedValueOnce(Response.json({ projects }));
  const editor = await listProjectsForEditor();
  expect(editor.projects).toEqual(projects);
  expect(send).toHaveBeenCalledOnce();
  send.mockResolvedValueOnce(Response.json({ path: "projects.yaml", instructions: { one: "", two: "new\n" } }));
  await expect(editor.loadInstructions()).resolves.toEqual([
    { project_id: "two", path: "projects.yaml", instructions: "new\n" },
    { project_id: "one", path: "projects.yaml", instructions: "" },
  ]);
  expect(send.mock.calls.map(([path]) => path)).toEqual(["/api/projects?view=editor", "/api/projects?view=instructions"]);
});

it("falls back to single reads only for the legacy list", async () => {
  const item = { project_id: "one", path: "projects.yaml", instructions: "first" };
  send.mockResolvedValueOnce(Response.json([{ id: "one" }])).mockResolvedValueOnce(Response.json(item));
  await expect((await listProjectsForEditor()).loadInstructions()).resolves.toEqual([item]);
  expect(send.mock.calls[1][0]).toBe("/api/projects/one/instructions");
});

it("does not request instructions for an empty ledger", async () => {
  for (const data of [null, [], { projects: [] }]) {
    send.mockResolvedValueOnce(Response.json(data));
    await expect((await listProjectsForEditor()).loadInstructions()).resolves.toEqual([]);
  }
  expect(send).toHaveBeenCalledTimes(3);
});

it("rejects incomplete or failed snapshots without creating blank drafts", async () => {
  for (const response of [
    Response.json({ path: "projects.yaml", instructions: { one: "first" } }),
    Response.json({ path: "", instructions: { one: "first", two: "second" } }),
    new Response("unavailable", { status: 503 }),
  ]) {
    send.mockResolvedValueOnce(Response.json({ projects: [{ id: "one" }, { id: "two" }] })).mockResolvedValueOnce(response);
    await expect((await listProjectsForEditor()).loadInstructions()).rejects.toThrow();
  }
  expect(send).toHaveBeenCalledTimes(6);
});

import { beforeEach, expect, it, vi } from "vitest";
import { listRoadmapTasks, taskSessionStates } from "./api";
import { request } from "./http";

vi.mock("./http", () => ({ request: vi.fn() }));
const send = vi.mocked(request);
const tasks = [{ ID: "a" }, { ID: "b" }, { ID: "c" }];

beforeEach(() => {
  send.mockReset();
});

it("waits for the board to request states and uses the advertised batch size", async () => {
  send.mockResolvedValueOnce(Response.json({ tasks, session_batch_size: 2 }))
    .mockResolvedValueOnce(Response.json({ b: null, a: "none" }))
    .mockResolvedValueOnce(Response.json({ c: "awaiting_approval" }));
  const board = await listRoadmapTasks();
  expect(send).toHaveBeenCalledOnce();
  await expect(taskSessionStates(board)).resolves.toEqual({ a: "none", b: null, c: "awaiting_approval" });
  expect(send.mock.calls.slice(1).map(([path, init]) => [path, init?.method, init?.body])).toEqual([
    ["/api/tasks/session-states", "POST", '["a","b"]'],
    ["/api/tasks/session-states", "POST", '["c"]'],
  ]);
});

it("uses single reads only with an older task list", async () => {
  send.mockResolvedValueOnce(Response.json(tasks.slice(0, 2)))
    .mockResolvedValueOnce(Response.json({ PlanState: "none" }))
    .mockResolvedValueOnce(new Response(null, { status: 404 }));
  await expect(taskSessionStates(await listRoadmapTasks())).resolves.toEqual({ a: "none", b: null });
  expect(send.mock.calls.slice(1)).toEqual([["/api/tasks/a/session"], ["/api/tasks/b/session"]]);
});

it("skips empty boards", async () => {
  for (const data of [null, [], { tasks: null, session_batch_size: 2 }]) {
    send.mockResolvedValueOnce(Response.json(data));
    await expect(taskSessionStates(await listRoadmapTasks())).resolves.toEqual({});
  }
  expect(send).toHaveBeenCalledTimes(3);
});

it("rejects a failed or partial batch without treating missing results as unstarted tasks", async () => {
  for (const response of [new Response("failure", { status: 404 }), Response.json({ a: null })]) {
    send.mockResolvedValueOnce(Response.json({ tasks, session_batch_size: 3 })).mockResolvedValueOnce(response);
    await expect(taskSessionStates(await listRoadmapTasks())).rejects.toThrow();
  }
  expect(send).toHaveBeenCalledTimes(4);
});

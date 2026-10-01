import type { DatabaseTool, Tool } from "@repo/zod-types";

export class ToolsSerializer {
  static serializeTool(dbTool: DatabaseTool): Tool {
    return {
      uuid: dbTool.uuid,
      name: dbTool.name,
      title: dbTool.title,
      description: dbTool.description,
      toolSchema: dbTool.toolSchema,
      outputSchema: dbTool.outputSchema,
      annotations: dbTool.annotations,
      created_at: dbTool.created_at.toISOString(),
      updated_at: dbTool.updated_at.toISOString(),
      mcp_server_uuid: dbTool.mcp_server_uuid,
    };
  }

  static serializeToolList(dbTools: DatabaseTool[]): Tool[] {
    return dbTools.map(this.serializeTool);
  }
}

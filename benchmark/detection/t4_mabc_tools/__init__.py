"""mABC adapter tool modules (benchmark specification): service-centric rewrites of the
mABC agents/tools/*.py files. Their prompt generator reads the module
SOURCE (get_agent_tool_list_prompt), so these docstrings are what the
agents see; the function bodies proxy the T4 evidence replay. Every
deviation from the original semantics is stated in the module docstring
(benchmark specification adaptation-record obligation).
"""

"""mABC ProcessScheduler tools, service-centric for the Loghub-3.0 corpus.
The ask_for_* sub-agent dispatchers mirror the originals (same seven-agent
collaboration and ReAct-ToT runs) with two documented adaptations: each
sub-agent's tool_path is pointed at THIS package's file (so the source-
generated tool prompts show the service-centric tools) and the tool env is
this package's module. Deferred imports keep the module importable for
prompt extraction without the mABC tree on sys.path.
"""

from importlib import import_module
from pathlib import Path

from benchmark.detection.t4_mabc_tools.evidence import get_evidence

_HERE = str(Path(__file__).resolve().parent)


def _run_subagent(agent_class_name: str, question: str, tools_module_name: str) -> str:
    agents_base_profile = import_module("agents.base.profile")
    agents_base_run = import_module("agents.base.run")
    tools_module = import_module(f"benchmark.detection.t4_mabc_tools.{tools_module_name}")
    agent = getattr(agents_base_profile, agent_class_name)()
    agent.tool_path = f"{_HERE}/{tools_module_name}.py"  # noqa: A001 - their prompt generator reads this file
    run = agents_base_run.ReActTotRun()
    eval_run = agents_base_run.ThreeHotCotRun()
    agents = [getattr(agents_base_profile, name)() for name in (
        "DataDetective", "DependencyExplorer", "SolutionEngineer",
        "ProbabilityOracle", "FaultMapper", "AlertReceiver", "ProcessScheduler")]
    return run.run(agent, question, vars(tools_module), eval_run, agents)


def ask_for_data_detective(question: str) -> str:
    """Asks the Data Detective Agent to collect and analyze service metrics
    and logs (query_service_metrics(service, stat), query_service_logs,
    list_services_stats). Describe the question in detail including the
    service names, because the Data Detective only knows what you tell it.

    Parameters:
    - question (str): the detailed question for the Data Detective.

    Returns:
    - str: the Data Detective's response.
    """
    return _run_subagent("DataDetective", question, "data_detective_tools")


def ask_for_dependency_explorer(question: str) -> str:
    """Asks the Dependency Explorer Agent to analyze the compose service
    dependency topology (get_service_dependencies,
    get_topology). Describe the question in detail including service names.

    Parameters:
    - question (str): the detailed question for the Dependency Explorer.

    Returns:
    - str: the Dependency Explorer's response.
    """
    return _run_subagent("DependencyExplorer", question, "dependency_explorer_tools")


def ask_for_probability_oracle(question: str) -> str:
    """Asks the Probability Oracle Agent to assess fault probabilities of
    services from their trigger-vs-baseline metric shifts
    (assess_service_fault_probability). Describe the question in detail.

    Parameters:
    - question (str): the detailed question for the Probability Oracle.

    Returns:
    - str: the Probability Oracle's response.
    """
    return _run_subagent("ProbabilityOracle", question, "probability_oracle_tools")


def ask_for_fault_mapper(question: str) -> str:
    """Asks the Fault Mapper Agent to build/update the fault web with fault
    probabilities (update_fault_web, get_fault_web).

    Parameters:
    - question (str): the detailed question for the Fault Mapper.

    Returns:
    - str: the Fault Mapper's response.
    """
    return _run_subagent("FaultMapper", question, "fault_mapper_tools")


def ask_for_solution_engineer(question: str) -> str:
    """Asks the Solution Engineer Agent to consolidate the analysis into a
    root-cause conclusion (query_previous_cases).

    Parameters:
    - question (str): the detailed question for the Solution Engineer.

    Returns:
    - str: the Solution Engineer's response.
    """
    return _run_subagent("SolutionEngineer", question, "solution_engineer_tools")


def get_incident_overview() -> str:
    """Returns the current incident's stack overview (per-service
    baseline/trigger activity) — the scheduler's orientation map.

    Parameters: none.

    Returns:
    - str: the service map text.
    """
    return get_evidence().list_services()

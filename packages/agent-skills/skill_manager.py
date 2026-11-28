#!/usr/bin/env python3
"""
CyberAgency Dynamic Skill Manager & Self-Learning Registry
Allows Gemini-4 agents to discover, register, learn, adapt, and execute python/shell skills dynamically.
"""

import os
import sys
import json
import importlib.util
import time
from datetime import datetime
from pathlib import Path

DEFAULT_SKILLS_DIR = Path(__file__).resolve().parent
SKILLS_DIR = os.environ.get("CYBERAGENCY_SKILLS_DIR", str(DEFAULT_SKILLS_DIR))
REGISTRY_FILE = os.path.join(SKILLS_DIR, "skills_registry.json")


class SkillManager:
    def __init__(self, skills_dir=None):
        self.skills_dir = str(skills_dir or os.environ.get("CYBERAGENCY_SKILLS_DIR") or DEFAULT_SKILLS_DIR)
        self.registry_file = os.path.join(self.skills_dir, "skills_registry.json")
        self.skills = {}
        self.load_registry()

    def load_registry(self):
        if os.path.exists(self.registry_file):
            try:
                with open(self.registry_file, "r") as f:
                    self.skills = json.load(f)
            except Exception as e:
                print(f"[SKILL_MGR_WARN] Error loading registry: {e}")
                self.skills = {}
        else:
            self.skills = {}

    def save_registry(self):
        Path(self.skills_dir).mkdir(parents=True, exist_ok=True)
        with open(self.registry_file, "w") as f:
            json.dump(self.skills, f, indent=2)

    def register_skill(self, skill_id, name, description, file_path, required_tools, author_agent="gemini-4-hydrogene-ciso", version="1.0"):
        skill_metadata = {
            "skill_id": skill_id,
            "name": name,
            "description": description,
            "file_path": file_path,
            "required_tools": required_tools,
            "author_agent": author_agent,
            "version": version,
            "registered_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        self.skills[skill_id] = skill_metadata
        self.save_registry()
        print(f"[SKILL_MGR] Registered skill: '{name}' ({skill_id}) by {author_agent}")
        return skill_metadata

    def list_skills(self):
        return self.skills

    def get_skill(self, skill_id):
        return self.skills.get(skill_id)

    def execute_skill(self, skill_id, **kwargs):
        skill_info = self.get_skill(skill_id)
        if not skill_info:
            return {"status": "ERROR", "message": f"Skill '{skill_id}' not found in registry."}

        raw_path = skill_info.get("file_path")
        if not isinstance(raw_path, str) or not raw_path.strip() or "\0" in raw_path:
            return {"status": "ERROR", "message": f"Invalid skill file path for '{skill_id}'."}

        raw_path = raw_path.strip()
        if ".." in Path(raw_path).parts:
            return {"status": "ERROR", "message": f"Path traversal rejected for skill '{skill_id}': '{raw_path}'."}

        skills_dir_abs = Path(os.path.abspath(self.skills_dir))
        if any(ancestor.is_symlink() for ancestor in (skills_dir_abs, *skills_dir_abs.parents)):
            return {"status": "ERROR", "message": f"Symlink path rejected for skills_dir: '{self.skills_dir}'."}

        candidate = raw_path if os.path.isabs(raw_path) else os.path.join(self.skills_dir, raw_path)
        candidate_abs = Path(os.path.abspath(candidate))
        if any(ancestor.is_symlink() for ancestor in (candidate_abs, *candidate_abs.parents)):
            return {"status": "ERROR", "message": f"Symlink path rejected for skill '{skill_id}': '{raw_path}'."}

        real_skills_dir = os.path.realpath(skills_dir_abs)
        real_file_path = os.path.realpath(candidate_abs)
        try:
            contained = os.path.commonpath([real_skills_dir, real_file_path]) == real_skills_dir
        except ValueError:
            contained = False

        if not contained or real_file_path == real_skills_dir:
            return {
                "status": "ERROR",
                "message": f"Skill path '{raw_path}' escapes skills directory '{real_skills_dir}'.",
            }

        if not os.path.isfile(real_file_path):
            return {"status": "ERROR", "message": f"Skill file '{real_file_path}' does not exist."}

        # Dynamically import module
        try:
            spec = importlib.util.spec_from_file_location(skill_id, real_file_path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            
            if hasattr(module, "run_skill"):
                result = module.run_skill(**kwargs)
                return {"status": "SUCCESS", "skill_id": skill_id, "result": result}
            else:
                return {"status": "ERROR", "message": f"Skill module '{skill_id}' missing 'run_skill' entry point."}
        except Exception as e:
            return {"status": "ERROR", "message": f"Execution error in skill '{skill_id}': {str(e)}"}

if __name__ == "__main__":
    mgr = SkillManager()
    print(f"[SKILL_MGR] Active Skills Count: {len(mgr.list_skills())}")
    for k, v in mgr.list_skills().items():
        print(f" - {k}: {v['name']} ({v['description']})")

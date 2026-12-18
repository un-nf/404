/* SPDX-License-Identifier: AGPL-3.0-only
 * TCX attach transaction. Private to the host manager translation unit. */
static int cmd_load_attach(const char *iface, const char *obj_path,
			   const char *bundle_path, const char *pin_dir,
			   int allow_regression, int decl_v4, int decl_v6)
{
	struct bpf_object *obj = NULL;
	struct bpf_program *prog;
	struct bpf_map *bundle_map, *stats_map, *scratch_map;
	struct bpf_map *flow_map, *active_map, *fscratch_map;
	struct bpf_map *cfg_map;
	int nat_v4 = -1, nat_v6 = -1;
	const char *nat_src4 = "?", *nat_src6 = "?";
	struct rose_bundle bundle;
	struct bpf_prog_info pinfo = {};
	__u32 pinfo_len = sizeof(pinfo);
	char pin_path[1024];
	char tag_hex[17];
	int ifindex, err = 2, rc;
	uint64_t tcx_revision = 0;
	uint8_t *obj_buf = NULL;
	size_t obj_len = 0;
	/* Provenance of the founding bundle (joint-wiring fix
	 * batch): resolved once here, recorded by
	 * record_attach_state at both attach paths. Not gated:
	 * see provenance_gate. */
	char la_mode[24], la_slice[65];
	int la_have;

	if (!valid_iface_name(iface)) {
		fprintf(stderr, "rose_manager: invalid interface "
			"name '%s' (kernel names only: 1 to 15 chars "
			"of [A-Za-z0-9_.-])\n", iface ? iface : "(null)");
		return 1;
	}
	if (context_guard() != 0)
		return 1;
	capability_posture();
	if (ensure_pin_dir_private(pin_dir) != 0)
		return 1;
	/* Read and manifest-verify the object bytes HERE, at the
	 * same fail-fast point the hash check always occupied; the
	 * open below consumes THIS buffer (bpf_object__open_mem),
	 * so the verified bytes are the loaded bytes. */
	obj_buf = read_verified_object(obj_path, &obj_len);
	if (!obj_buf)
		return 2;
	if (load_bundle_file(bundle_path, &bundle) != 0) {
		free(obj_buf);
		return 1;
	}
	print_bundle_summary("bundle", &bundle);
	la_have = settings_provenance(bundle_path, &bundle,
				      la_mode, sizeof(la_mode),
				      la_slice, sizeof(la_slice));

	/* revision monotonicity is gated HERE, before any effect
	 * (no object load, no pins, no map write, no attach), exactly
	 * as cmd_apply gates it pre-effect. The previous flow checked
	 * only inside record_attach_state, after the bundle had been
	 * written and the program attached, and demoted a regression
	 * to a warning: a replayed old bundle took effect while the
	 * state file kept the higher mark (applied != recorded). */
	{
		struct rose_state st;
		char err[192];
		int gate_rc, state_was_absent;

		state_load(&st);
		state_was_absent = !st.present;
		/* a corrupt or journal-stale state refuses
		 * here, before the monotonicity check reads it. */
		gate_rc = state_refuse_untrusted("load-attach", &st);
		if (gate_rc != 0) {
			free(obj_buf);
			return gate_rc;
		}
		if (state_check_bundle(&st, &bundle, allow_regression,
				       err, sizeof(err)) != 0) {
			fprintf(stderr, "rose_manager: %s\n", err);
			free(obj_buf);
			return 1;
		}
		/* a state born here opens a new journal
		 * cross-check window (state_journal_behind reads
		 * receipts only after the last such marker). It is
		 * journal-before-effect like every intent: if the
		 * marker cannot be written, the attach does not
		 * proceed on an unmarked lifetime. */
		if (state_was_absent &&
		    journal_log("state created by load-attach iface=%s "
				"(A27): journal cross-check window opens "
				"here", iface) != 0) {
			fprintf(stderr, "rose_manager: journal write "
				"failed; aborting before attach (fail "
				"closed, A8)\n");
			free(obj_buf);
			return 1;
		}
	}

	/* R2 (traceroute reconciliation): resolve the recorded
	 * native initials BEFORE any effect, so a refusal leaves
	 * nothing behind, and so the C-A3 recovery read of the
	 * surviving attach config happens before the pinning step
	 * below replaces the pins. */
	if (resolve_native_initials(iface, pin_dir, decl_v4, decl_v6,
				     &nat_v4, &nat_v6, &nat_src4,
				     &nat_src6) != 0) {
		free(obj_buf);
		return 1;
	}
	printf("native_ttl: v4 recorded (source %s), v6 recorded "
	       "(source %s)\n", nat_src4, nat_src6);
	journal_log("native initials resolved: v4 recorded (source "
		    "%s), v6 recorded (source %s)", nat_src4,
		    nat_src6);

	ifindex = (int)if_nametoindex(iface);
	if (!ifindex) {
		fprintf(stderr, "rose_manager: no such interface %s\n", iface);
		free(obj_buf);
		return 1;
	}
	/* Stale-interface trap: attaching to a down or
	 * non-carrying interface succeeds mechanically and
	 * shapes nothing. Staged attach (protection in place
	 * before the link rises) is a legitimate flow, so this
	 * warns loudly instead of refusing; watch carries the
	 * honest verdict (NOT_PROTECTED while the attach
	 * interface is down, carrying= fields otherwise). */
	{
		struct iface_carry carry;

		iface_carry_check(iface, &carry);
		if (carry.exists && !carry.up) {
			fprintf(stderr, "rose_manager: WARNING: "
				"interface %s is DOWN; attaching "
				"there shapes no traffic until it "
				"is up, and watch will read "
				"NOT_PROTECTED "
				"reason=attach-iface-down "
				"meanwhile\n", iface);
			journal_log("WARNING load-attach "
				    "iface=%s is down; attach "
				    "shapes nothing until the "
				    "interface is up "
				    "(stale-interface trap)",
				    iface);
		} else if (carry.has_default &&
			   !carry.default_via_iface) {
			fprintf(stderr, "rose_manager: WARNING: "
				"the default route leaves via %s, "
				"not %s; if this chassis carries "
				"traffic by policy routing that "
				"is intended, otherwise Rose "
				"would shape an interface traffic "
				"does not take\n",
				carry.default_dev, iface);
			journal_log("WARNING load-attach "
				    "iface=%s is not the "
				    "default-route device (%s); "
				    "carrying depends on policy "
				    "routing this check cannot "
				    "see", iface,
				    carry.default_dev);
		}
	}

	obj = bpf_object__open_mem(obj_buf, obj_len, NULL);
	free(obj_buf);
	obj_buf = NULL;
	if (!obj) {
		fprintf(stderr, "rose_manager: open object failed\n");
		return 2;
	}

	prog = bpf_object__find_program_by_name(obj, ROSE_PROG_NAME);
	if (!prog) {
		fprintf(stderr, "rose_manager: program %s not found\n",
			ROSE_PROG_NAME);
		goto out;
	}
	/* TCX-first: libbpf 1.5 takes the attach point from the
	 * program's expected attach type at attach_tcx() time. */
	bpf_program__set_expected_attach_type(prog, BPF_TCX_EGRESS);

	if (bpf_object__load(obj) != 0) {
		fprintf(stderr, "rose_manager: load object failed: %s\n",
			strerror(errno));
		goto out;
	}
	if (bpf_program__type(prog) != BPF_PROG_TYPE_SCHED_CLS) {
		fprintf(stderr, "rose_manager: program type is not SCHED_CLS\n");
		goto out;
	}
	if (bpf_obj_get_info_by_fd(bpf_program__fd(prog), &pinfo,
				   &pinfo_len) != 0) {
		fprintf(stderr, "rose_manager: prog info failed\n");
		goto out;
	}
	hex_encode(pinfo.tag, 8, tag_hex);
	printf("prog_id=%u\nprog_tag=%s\nprog_name=%s\n", pinfo.id, tag_hex,
	       pinfo.name);

	bundle_map = bpf_object__find_map_by_name(obj, ROSE_BUNDLE_MAP_NAME);
	stats_map = bpf_object__find_map_by_name(obj, ROSE_STATS_MAP_NAME);
	scratch_map = bpf_object__find_map_by_name(obj, ROSE_SCRATCH_MAP_NAME);
	flow_map = bpf_object__find_map_by_name(obj, ROSE_FLOW_MAP_NAME);
	active_map = bpf_object__find_map_by_name(obj, ROSE_ACTIVE_MAP_NAME);
	fscratch_map = bpf_object__find_map_by_name(obj,
						    ROSE_FLOW_SCRATCH_MAP_NAME);
	cfg_map = bpf_object__find_map_by_name(obj, ROSE_CFG_MAP_NAME);
	if (!bundle_map || !stats_map || !scratch_map || !flow_map ||
	    !active_map || !fscratch_map || !cfg_map) {
		fprintf(stderr, "rose_manager: expected maps not found\n");
		goto out;
	}
	{
		uint32_t expect_ids[7];

		if (verify_bundle_map_abi(bpf_map__fd(bundle_map),
					  &expect_ids[0]) != 0)
			goto out;
		if (map_id_of(bpf_map__fd(stats_map), &expect_ids[1]) != 0 ||
		    map_id_of(bpf_map__fd(scratch_map), &expect_ids[2]) != 0 ||
		    map_id_of(bpf_map__fd(flow_map), &expect_ids[3]) != 0 ||
		    map_id_of(bpf_map__fd(active_map), &expect_ids[4]) != 0 ||
		    map_id_of(bpf_map__fd(fscratch_map),
			      &expect_ids[5]) != 0 ||
		    map_id_of(bpf_map__fd(cfg_map), &expect_ids[6]) != 0)
			goto out;
		printf("bundle_map_id=%u\n", expect_ids[0]);
		if (verify_prog_binding(pinfo.id, pinfo.tag, expect_ids,
					7) != 0)
			goto out;
		printf("identity: prog %u bound to full map set "
		       "{%u,%u,%u,%u,%u,%u,%u}\n",
		       pinfo.id, expect_ids[0], expect_ids[1],
		       expect_ids[2], expect_ids[3], expect_ids[4],
		       expect_ids[5], expect_ids[6]);
	}

	/* Audit before replacing maps. A matching program name or tag alone
	 * does not establish ownership. The kernel rechecks the revision. */
	{
		uint32_t ids[16], count = 0;
		struct stat st;
		int len = snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir, ROSE_LINK_NAME);
		if (len < 0 || (size_t)len >= sizeof(pin_path) ||
		    lstat(pin_path, &st) == 0 || errno != ENOENT ||
		    tcx_query_progs(ifindex, ids, 16, &count, &tcx_revision) ||
		    !tcx_revision || count || count_classic_egress_filters(iface) != 0) {
			fprintf(stderr, "rose_manager: strict coexistence refuses occupied or unverifiable TCX/classic egress or link pin on %s; inspect and detach the owning installation first\n", iface);
			goto out;
		}
	}
	/* Pin ownership: this manager owns the pins under pin_dir
	 * (privacy enforced by ensure_pin_dir_private above; pins 0600;
	 * pre-existing pins are inspected before replacement, A5). */
	if (pin_map_inspected(bundle_map, pin_dir, ROSE_BUNDLE_MAP_NAME) != 0 ||
	    pin_map_inspected(stats_map, pin_dir, ROSE_STATS_MAP_NAME) != 0 ||
	    pin_map_inspected(scratch_map, pin_dir, ROSE_SCRATCH_MAP_NAME) != 0 ||
	    pin_map_inspected(flow_map, pin_dir, ROSE_FLOW_MAP_NAME) != 0 ||
	    pin_map_inspected(active_map, pin_dir, ROSE_ACTIVE_MAP_NAME) != 0 ||
	    pin_map_inspected(fscratch_map, pin_dir,
			      ROSE_FLOW_SCRATCH_MAP_NAME) != 0 ||
	    pin_map_inspected(cfg_map, pin_dir, ROSE_CFG_MAP_NAME) != 0)
		goto out;
	printf("pins: %s/{%s,%s,%s,%s,%s,%s,%s} (dir 0700, pins 0600)\n",
	       pin_dir, ROSE_BUNDLE_MAP_NAME, ROSE_STATS_MAP_NAME,
	       ROSE_SCRATCH_MAP_NAME, ROSE_FLOW_MAP_NAME,
	       ROSE_ACTIVE_MAP_NAME, ROSE_FLOW_SCRATCH_MAP_NAME,
	       ROSE_CFG_MAP_NAME);

	/* Fail-closed order: bundle in and verified BEFORE attach.
	 * The intent journal write itself fails closed. */
	if (journal_log("intent apply (load-attach) profile=%u "
			"revision=%u epoch=%llu%s",
			bundle.profile_id, bundle.profile_revision,
			(unsigned long long)bundle.profile_epoch,
			allow_regression ?
				" (operator regression override)" : "") != 0) {
		fprintf(stderr, "rose_manager: journal intent write failed; "
				"aborting before effect (fail closed, A8)\n");
		goto out;
	}
	rc = write_bundle_verified(bpf_map__fd(bundle_map), 0, &bundle);
	if (rc == -2) {
		err = 3;
		goto out;
	}
	if (rc != 0)
		goto out;
	/* Attach is generation 0 by definition: the fresh
	 * object's active map is already zero, but write it
	 * explicitly so the invariant does not rest on a default. */
	{
		__u32 zero = 0;

		if (bpf_map_update_elem(bpf_map__fd(active_map), &zero,
					&zero, BPF_ANY) != 0) {
			fprintf(stderr, "rose_manager: cannot set active "
					"generation 0\n");
			goto out;
		}
	}
	/* Per-attach config (R2): the recorded native initials,
	 * written before attach and verified by readback, exactly
	 * like the bundle. Apply and rotate never write this map:
	 * the recorded native is an attach-lifetime fact. */
	{
		struct rose_attach_cfg cfg = {};
		struct rose_attach_cfg rb;
		__u32 zero = 0;

		cfg.native_v4 = (uint8_t)nat_v4;
		cfg.native_v6 = (uint8_t)nat_v6;
		cfg.flags = ROSE_CFG_F_VALID;
		if (bpf_map_update_elem(bpf_map__fd(cfg_map), &zero,
					&cfg, BPF_ANY) != 0 ||
		    bpf_map_lookup_elem(bpf_map__fd(cfg_map), &zero,
					&rb) != 0 ||
		    rb.native_v4 != cfg.native_v4 ||
		    rb.native_v6 != cfg.native_v6 ||
		    !(rb.flags & ROSE_CFG_F_VALID)) {
			fprintf(stderr, "rose_manager: cannot write or "
				"verify the per-attach config "
				"(recorded native initials)\n");
			goto out;
		}
	}
	printf("attach_cfg: recorded native initials verified by "
	       "readback\n");
	journal_log("receipt apply (load-attach) profile=%u revision=%u "
		    "epoch=%llu verified%s",
		    bundle.profile_id, bundle.profile_revision,
		    (unsigned long long)bundle.profile_epoch,
		    allow_regression ?
			" (operator regression override)" : "");
	printf("bundle_applied: revision=%u verified by readback\n",
	       bundle.profile_revision);

	/* TS pairing BEFORE egress attach (fail closed, see
	 * attach_ts_ingress). */
	if (bundle.ts_policy == ROSE_TS_OFFSET &&
	    attach_ts_ingress(obj_path, iface, ifindex, pin_dir,
			      bpf_map__fd(bundle_map)) != 0)
		goto out;

	{
		if (journal_log("intent attach(tcx) iface=%s prog_id=%u "
				"bundle_revision=%u",
				iface, pinfo.id, bundle.profile_revision) != 0) {
			fprintf(stderr,
				"rose_manager: journal intent write failed; "
				"aborting before attach (fail closed, A8)\n");
			goto out;
		}
		{
			DECLARE_LIBBPF_OPTS(bpf_tcx_opts, tcx_opts);
			struct bpf_link *link;

			tcx_opts.expected_revision = tcx_revision;
			link = bpf_program__attach_tcx(prog, ifindex,
						       &tcx_opts);
			if (!link || libbpf_get_error(link)) {
				fprintf(stderr, "rose_manager: TCX attach failed on %s: %s\n",
					iface, strerror(errno));
				goto out;
			}
			rc = bpf_link__pin(link, pin_path);
			if (rc != 0) {
				fprintf(stderr,
					"rose_manager: pin TCX link failed: "
					"%s\n", strerror(-rc));
				bpf_link__destroy(link);
				goto out;
			}
			chmod(pin_path, 0600);
			bpf_link__destroy(link); /* pin keeps it alive */
			journal_log("receipt attach(tcx) iface=%s "
				    "prog_id=%u ok", iface, pinfo.id);
			printf("attached(tcx): iface=%s egress prog_id=%u "
			       "link pinned at %s/%s\n",
			       iface, pinfo.id, pin_dir, ROSE_LINK_NAME);
			err = record_attach_state(&pinfo, iface, obj_path, &bundle,
					  nat_v4, nat_v6,
					  la_have ? la_mode : NULL,
					  la_have ? la_slice : NULL,
					  allow_regression) != 0 ? 3 : 0;
			goto out;
		}

	}
out:
	bpf_object__close(obj);
	return err;
}

import sys; sys.path.insert(0, '/work4/paper')
from refs import REF as R4
KEEP = ['wong', 'jarkas', 'nist190', 'choi', 'malhotra', 'ghost', 'ohm', 'ladisa', 'liu_dh', 'trivy', 'tsouka', 'intoto', 'sigstore', 'slsa', 'aldiabat', 'ciiv',
        'shil', 'aly', 'koksal', 'warp', 'acewarp', 'ada', 'kubespt', 'schmidt', 'singhmig', 'patrol', 'cher', 'kubef', 'gitcon', 'jidmis', 'nmitcon', 'nistir', 'oci',
        'kosc', 'kev', 'ghorab', 'bufa', 'chura', 'talu', 'zhou', 'zhangmtd', 'shadow', 'k8ssvc', 'k8snp', 'kimcj', 'karn', 'rios']
REF = {k: R4[k] for k in KEEP}
REF.update({
 'rajapakse': 'R. N. Rajapakse, M. Zahedi, M. A. Babar, and H. Shen, “Challenges and solutions when adopting DevSecOps: A systematic review,” Inf. Softw. Technol., vol. 141, Art. no. 106700, 2022, doi: 10.1016/j.infsof.2021.106700.',
 'okafor': 'C. Okafor, T. R. Schorlemmer, S. Torres-Arias, and J. C. Davis, “SoK: Analysis of software supply chain security by establishing secure design properties,” in Proc. ACM Workshop Softw. Supply Chain Offensive Res. Ecosyst. Defenses (SCORED), Los Angeles, CA, USA, 2022, pp. 15–24, doi: 10.1145/3560835.3564556.',
 'ishgair': 'E. Abu Ishgair, M. S. Melara, and S. Torres-Arias, “SoK: A defense-oriented evaluation of software supply chain security,” 2024, arXiv:2405.14993.',
 'gu_ci': 'Y. Gu et al., “Continuous intrusion: Characterizing the security of continuous integration services,” in Proc. IEEE Symp. Secur. Privacy (SP), San Francisco, CA, USA, 2023, pp. 1561–1577, doi: 10.1109/SP46215.2023.00149.',
 'koishy': 'I. Koishybayev et al., “Characterizing the security of GitHub CI workflows,” in Proc. 31st USENIX Secur. Symp., Boston, MA, USA, 2022, pp. 2747–2763.',
 'argus': 'S. Muralee et al., “ARGUS: A framework for staged static taint analysis of GitHub workflows and actions,” in Proc. 32nd USENIX Secur. Symp., Anaheim, CA, USA, 2023.',
 'fares': 'M. Fares, Y. Gamage, and B. Baudry, “Unpacking security scanners for GitHub Actions workflows,” 2026, arXiv:2601.14455.',
 'pan': 'Z. Pan et al., “Ambush from all sides: Understanding security threats in open-source software CI/CD pipelines,” IEEE Trans. Dependable Secure Comput., vol. 21, no. 1, pp. 403–418, Jan./Feb. 2024, doi: 10.1109/TDSC.2023.3253572.',
 'delicheh': 'H. Onsori Delicheh, A. Decan, and T. Mens, “Quantifying security issues in reusable JavaScript actions in GitHub workflows,” in Proc. 21st Int. Conf. Mining Softw. Repositories (MSR), Lisbon, Portugal, 2024.',
 'stride': 'S. Dhandapani, “Enhancing software supply chain security through STRIDE-based threat modelling of CI/CD pipelines,” 2025, arXiv:2506.06478.',
 'jenkins': 'Jenkins Project. Pipeline Syntax. Accessed: Dec. 20, 2026. [Online]. Available: https://www.jenkins.io/doc/book/pipeline/syntax/',
 'jenkinsapi': 'Jenkins Project. Remote Access API. Accessed: Dec. 20, 2026. [Online]. Available: https://www.jenkins.io/doc/book/using/remote-access-api/',
 'beei': 'T. G. Mohan Kumar, H. A. Sanjay, and K. A. Shastry, “DevSecOps-based vulnerability detection framework for Docker images with runtime anomaly detection and adaptive policy enforcement,” Bull. Electr. Eng. Informat., accepted for publication.',
})
